#include "ns3/core-module.h"
#include "ns3/lorawan-module.h"
#include "ns3/mobility-helper.h"
#include "ns3/constant-position-mobility-model.h" // NEW: fixed position for the attacker
#include "ns3/point-to-point-helper.h"
#include "ns3/rectangle.h" //needed for random movement and bounds of environment

#include <sstream> //allows building text and writing to console.
#include <cmath>   //for working with SNR
#include <fstream> //for writing packet records to CSV files to feed into IDS.
#include <map>     //for lookup tables mapping.
#include <vector>  //for dynamic arrays to support easy record keeping.
#include <set>     // NEW: set of attack packet IDs
#include <iomanip> // NEW: fixed-width formatting (hex DevAddr, timestamps)

using namespace ns3;
using namespace lorawan;

NS_LOG_COMPONENT_DEFINE("ProjectSimulation"); //for logging purposes

void OnDataRateChange(uint8_t oldDr, uint8_t newDr) //record change in data rate setting on node
{
    NS_LOG_DEBUG("DR" << unsigned(oldDr) << " -> DR" << unsigned(newDr));
}

void OnTxPowerChange(double oldTxPower, double newTxPower) //record change in transmission power setting on node
{
    NS_LOG_DEBUG(oldTxPower << " dBm -> " << newTxPower << " dBm");
}

// -- Structs for CSV Logging -- //
//the details when transmitting at node (ground truth)
struct TransmitRecord
{
    uint32_t nodeId;          // device index 0..nDevices-1 (true sender)
    uint32_t deviceAddress;   // LoRaWAN sender address in the packet

    uint16_t frameCounter;    // frame counter in the frame
    uint8_t sf;               // spreading factor used

    double sentTime;          // when it was sent (s)
    double transmitPower;     // transmit power used (dBm)
    double x, y, z;           // device position when transmitting (m)
    double gatewayDist;       // distance to gateway (m)

    std::string outcome;      // fate of packet
};

//the details when receiving at gateway, along with ground truth for labelling (gateway dosent see)
struct ReceiveRecord
{
    uint32_t deviceAddress;   // LoRaWAN sender address in the packet

    uint16_t frameCounter;    // frame counter in the frame
    uint8_t sf;               // spreading factor used

    double receivedTime;      // when it was received (s)
    double channelFrequency;  // received frequency used (Hz)
    double rssi;              // received signal strength (dBm)
    double snr;               // signal-to-noise ratio (dB)
    uint32_t size;            // NEW: frame size in bytes (PHY payload, incl. 4-byte MIC as on real radios)
    uint8_t mtype;            // NEW: LoRaWAN message type (2 = unconfirmed uplink)
    uint8_t fport;            // NEW: frame port
    std::string payloadBase64;// NEW: frame bytes in base64, as in LoED's physical_payload

    //Ground Truth (Gateway and IDS cannot see, used for easy labelling and analysis)
    int trueNode;               // who really sent it (-1 if attacker unknown)
    double trueSentTime;        // when it was sent (s)
    double trueX, trueY, trueZ; // node position when sending (m)
    double trueGatewayDist;     // distance to gateway (m)
    int isAttack;               // ground truth label: 0 = benign, 1 = attack
    std::string attackType;     // NEW: "none", "replay" or "impersonation"
    int victimNode;             // NEW: node whose identity the attack used (-1 if benign)
    double originalSentTime;    // NEW: when the real device first sent this frame (NAN if forged)
};

// -- Storing Records for CSV Logging --//
static std::vector<TransmitRecord> transmitRecords; //transmitted log rows
static std::vector<ReceiveRecord> receiveRecords;   //received log rows
static std::map<std::pair<uint32_t, uint16_t>, size_t> transmitRecordIndex; //maps nodeId and frameCounter to row in transmitRecords
static std::map<uint32_t, uint32_t> addressToNode;  //maps deviceAddress to nodeId
static NodeContainer endDevicesList; //global copy of the end devices (nodes) list
static Ptr<MobilityModel> gatewayMobility; //stores gateway position for distance calculations

//helper function to read the node address and frame counter from a LoRaWAN uplink, returns false if given packet is not an uplink
static bool readUplinkInfo(Ptr<const Packet> packet, uint32_t& deviceAddress, uint16_t& frameCounter)
{
    //make copy of packet
    Ptr<Packet> packetCopy = packet->Copy();
    LorawanMacHeader macHeader;
    packetCopy->RemoveHeader(macHeader); //remove mac header and store copy of it.
    if (!macHeader.IsUplink())
    {
        return false; //if not uplink, stop here and return false
    }
    LoraFrameHeader frameHeader;
    frameHeader.SetAsUplink(); //tell the parser which layout to expect
    packetCopy->RemoveHeader(frameHeader); //remove frame header and store copy of it.
    deviceAddress = frameHeader.GetAddress().Get();
    frameCounter = frameHeader.GetFCnt();
    return true; //successfully gotten address and framecount from uplink.
}


//helper function to find the record associated with a packet
static TransmitRecord* FindTransmitRecord(Ptr<const Packet> packet)
{
    uint32_t deviceAddress;
    uint16_t frameCounter;
    if (!readUplinkInfo(packet, deviceAddress, frameCounter) || addressToNode.count(deviceAddress) == 0)
    {
        return nullptr; //not an uplink or address not present in mapping
    }
    std::map<std::pair<uint32_t, uint16_t>, size_t>::iterator deviceRecord = transmitRecordIndex.find({addressToNode[deviceAddress], frameCounter});
    if (deviceRecord == transmitRecordIndex.end())
    {
        return nullptr; //did not find record
    }
    return &transmitRecords[deviceRecord -> second];
}


// ============================================================================
// NEW: JITTERED PERIODIC TRAFFIC
// Real LoRaWAN devices randomise their transmission times so they do not synchronise and
// collide (The Things Industries device best practices recommend about +-20% jitter).
// ns-3's PeriodicSender sends at an exact fixed interval, which makes timing unrealistically
// regular, so each device here waits period * (1 + U(-jitter, +jitter)) between uplinks.
// ============================================================================
static Ptr<UniformRandomVariable> trafficRng;  // jitter random numbers (fixed stream)
static double trafficPeriod = 600;             // mean seconds between uplinks
static double trafficJitter = 0.2;             // +-20% of the period
static double trafficStopTime = 24 * 3600.0;   // no uplinks after this time (s)
static uint32_t trafficPacketSize = 20;        // application payload bytes

static void SendUplink(uint32_t nodeId)
{
    if (Simulator::Now().GetSeconds() >= trafficStopTime)
    {
        return;
    }
    Ptr<LorawanMac> mac = DynamicCast<LoraNetDevice>(endDevicesList.Get(nodeId)->GetDevice(0))->GetMac();
    mac->Send(Create<Packet>(trafficPacketSize));
    double wait = trafficPeriod * (1 + trafficRng->GetValue(-trafficJitter, trafficJitter));
    Simulator::Schedule(Seconds(wait), &SendUplink, nodeId);
}

// ============================================================================
// NEW: ATTACK MODEL
// Two attacker sites, each with a send-only LoRa radio (as in Gu et al.'s frame-delay attack):
//   jammerPhy   : "collider" close to the gateway, destroys a victim's frame there
//   attackerPhy : transmitter at a typical device distance, sends the replayed / forged frames
// (A transmitter close to the gateway would arrive ~27 dB stronger than real devices; ADR would then
//  "trust" that strong link and cut the victim's power until its genuine packets are lost.)
// The radios are NOT registered as receivers on the channel, so with
// --attack=none the simulation is exactly the same as without this code.
// ============================================================================
struct AttackInfo
{
    std::string type;        // "replay" or "impersonation"
    int victimNode;          // whose identity is used
    double attackerSentTime; // when the attacker transmitted it (s)
    double originalSentTime; // replay: when the victim first sent the frame; impersonation: NAN
};

static std::string attackMode = "none";        // none / replay / impersonation
static double attackStartTime = 6 * 3600.0;    // earliest attack start (s), so devices build a clean history first
static double attackProb = 1.0;                // chance each victim uplink INSIDE its window is attacked (1 = sustained)
static std::map<uint32_t, std::pair<double, double>> attackWindows; // victim -> (start, end) of its attack window (s)
static double replayMinDelay = 30;             // replay delay range (s)
static double replayMaxDelay = 300;
static double uplinkPeriod = 600;              // copy of periodBetweenUploads (for impersonation timing)
static std::set<uint32_t> victimNodes;         // node ids under attack
static Ptr<SimpleEndDeviceLoraPhy> jammerPhy;  // collider radio
static Ptr<SimpleEndDeviceLoraPhy> attackerPhy;// replay / forgery radio
static Ptr<MobilityModel> attackerMobility;    // transmitter position
static Ptr<MobilityModel> colliderMobility;    // collider position
static Ptr<UniformRandomVariable> attackRng;   // attacker's own random numbers (fixed stream)
static std::map<uint64_t, AttackInfo> attackPackets; // packet UID -> ground truth, for every attack frame sent
static uint32_t jamsSent = 0, replaysSent = 0, forgedSent = 0;
static const uint32_t EU_FREQUENCIES[3] = {868100000, 868300000, 868500000};

// LoRa transmission settings for a given SF (same defaults the devices use)
static LoraTxParameters MakeTxParams(uint8_t sf)
{
    LoraTxParameters params;
    params.spreadingFactor = sf;
    params.lowDataRateOptimize = (sf >= 11); // mandated for SF11/SF12
    return params;
}

// Which of the three EU channels a device's radio is currently tuned to
static uint32_t CurrentFrequency(Ptr<EndDeviceLoraPhy> phy)
{
    for (uint32_t f : EU_FREQUENCIES)
    {
        if (phy->IsOnFrequency(f))
        {
            return f;
        }
    }
    return EU_FREQUENCIES[0];
}

// Byte-for-byte copy of a frame as a NEW packet (new ID), like an attacker re-transmitting recorded bytes
static Ptr<Packet> CopyFrameBytes(Ptr<const Packet> packet)
{
    std::vector<uint8_t> bytes(packet->GetSize());
    packet->CopyData(bytes.data(), bytes.size());
    return Create<Packet>(bytes.data(), bytes.size());
}

// Send an attack frame from the attacker radio (retries shortly if the radio is busy)
static void TransmitAttackFrame(Ptr<Packet> frame, uint8_t sf, uint32_t frequency, AttackInfo info)
{
    if (attackerPhy->IsTransmitting())
    {
        Simulator::Schedule(Seconds(2), &TransmitAttackFrame, frame, sf, frequency, info);
        return;
    }
    info.attackerSentTime = Simulator::Now().GetSeconds();
    attackPackets[frame->GetUid()] = info; // remember: this packet is an attack (ground truth)
    attackerPhy->Send(frame, frequency, IQPolarity::UP, MakeTxParams(sf), 14);
    if (info.type == "replay")
    {
        replaysSent++;
    }
    else
    {
        forgedSent++;
    }
}

// Collider: transmit a non-decodable signal (inverted chirps, like a downlink) on the victim's
// channel and SF, starting with the victim's frame and lasting longer. The gateway counts it as
// interference (destroying the victim's frame) but never decodes it as an uplink.
static bool JamFrame(uint32_t frameSize, uint8_t sf, uint32_t frequency)
{
    if (jammerPhy->IsTransmitting())
    {
        return false; // collider busy with another victim
    }
    Ptr<Packet> noise = Create<Packet>(frameSize + 8); // longer than the victim's frame
    LoraFrameHeader frameHeader;
    frameHeader.SetAsDownlink();
    frameHeader.SetAddress(LoraDeviceAddress(0)); // addressed to nobody
    noise->AddHeader(frameHeader);
    LorawanMacHeader macHeader;
    macHeader.SetFType(LorawanMacHeader::UNCONFIRMED_DATA_DOWN);
    noise->AddHeader(macHeader);
    jammerPhy->Send(noise, frequency, IQPolarity::DOWN, MakeTxParams(sf), 14);
    jamsSent++;
    return true;
}

// Called whenever a VICTIM device sends an uplink: decide whether to attack it
static void OnVictimSent(uint32_t nodeId, Ptr<const Packet> packet)
{
    // Sustained attack: every uplink inside this victim's attack window is attacked
    double now = Simulator::Now().GetSeconds();
    const std::pair<double, double>& window = attackWindows[nodeId];
    if (now < window.first || now > window.second || attackRng->GetValue() >= attackProb)
    {
        return;
    }
    Ptr<EndDeviceLoraPhy> victimPhy = DynamicCast<EndDeviceLoraPhy>(
        DynamicCast<LoraNetDevice>(endDevicesList.Get(nodeId)->GetDevice(0))->GetPhy());
    LoraTag tag;
    packet->PeekPacketTag(tag);
    uint8_t sf = tag.GetSpreadingFactor();       // victim's current SF
    uint32_t frequency = CurrentFrequency(victimPhy);

    if (attackMode == "replay")
    {
        // Frame-delay attack (Gu et al.): record the frame, destroy the original with the
        // collider, then replay the recorded bytes later. MIC and FCnt stay valid.
        if (!JamFrame(packet->GetSize(), sf, frequency))
        {
            return;
        }
        double delay = attackRng->GetValue(replayMinDelay, replayMaxDelay);
        AttackInfo info{"replay", (int)nodeId, NAN, Simulator::Now().GetSeconds()};
        Simulator::Schedule(Seconds(delay), &TransmitAttackFrame, CopyFrameBytes(packet), sf, frequency, info);
    }
    else if (attackMode == "impersonation")
    {
        // Impersonation: a forged uplink using the victim's address and the next frame counter
        // (an attacker holding leaked keys), sent from the attacker's location between the
        // victim's own uplinks.
        Ptr<Packet> copy = packet->Copy();
        LorawanMacHeader macHeader;
        copy->RemoveHeader(macHeader);
        LoraFrameHeader frameHeader;
        frameHeader.SetAsUplink();
        copy->RemoveHeader(frameHeader);
        frameHeader.SetFCnt(frameHeader.GetFCnt() + 1); // next counter value
        copy->AddHeader(frameHeader);
        copy->AddHeader(macHeader);
        double delay = attackRng->GetValue(0.1 * uplinkPeriod, 0.9 * uplinkPeriod);
        uint32_t forgedFrequency = EU_FREQUENCIES[attackRng->GetInteger(0, 2)];
        AttackInfo info{"impersonation", (int)nodeId, NAN, NAN};
        Simulator::Schedule(Seconds(delay), &TransmitAttackFrame, CopyFrameBytes(copy), sf, forgedFrequency, info);
    }
}

// NEW: base64 encoding, used to log the frame bytes like LoED's "physical_payload" column
static std::string Base64(const std::vector<uint8_t>& bytes)
{
    static const char* table = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    for (size_t i = 0; i < bytes.size(); i += 3)
    {
        uint32_t chunk = bytes[i] << 16;
        if (i + 1 < bytes.size()) chunk |= bytes[i + 1] << 8;
        if (i + 2 < bytes.size()) chunk |= bytes[i + 2];
        out += table[(chunk >> 18) & 63];
        out += table[(chunk >> 12) & 63];
        out += (i + 1 < bytes.size()) ? table[(chunk >> 6) & 63] : '=';
        out += (i + 2 < bytes.size()) ? table[chunk & 63] : '=';
    }
    return out;
}

// -- packet logging callbacks -- //
//when node sends uplink
static void OnDeviceSent(uint32_t nodeId, Ptr<const Packet> packet)
{
    Ptr<Node> node = endDevicesList.Get(nodeId); //get node using id
    Ptr<EndDeviceLorawanMac> nodeMac = DynamicCast<EndDeviceLorawanMac>(DynamicCast<LoraNetDevice>(node->GetDevice(0))->GetMac()); //get mac layer of the node (to get data rate and power at current instant)
    Ptr<MobilityModel> nodeMobilityModel = node->GetObject<MobilityModel>(); //get mobility model (for gateway distance calculation)

    //create record and add details to it.
    TransmitRecord record;
    record.nodeId = nodeId;
    readUplinkInfo(packet, record.deviceAddress, record.frameCounter);
    record.sf = nodeMac->GetSfFromDataRate(nodeMac->GetDataRate()); //uses EU standard
    record.sentTime = Simulator::Now().GetSeconds();
    record.transmitPower = nodeMac->GetTransmissionPowerDbm();
    record.x = nodeMobilityModel->GetPosition().x;
    record.y = nodeMobilityModel->GetPosition().y;
    record.z = nodeMobilityModel->GetPosition().z;
    record.gatewayDist = nodeMobilityModel->GetDistanceFrom(gatewayMobility);
    record.outcome = "pending"; //status will be updated by gateway reception function

    transmitRecordIndex[{nodeId, record.frameCounter}] = transmitRecords.size(); //map record
    transmitRecords.push_back(record); //add record to list
}

//when gateway receives a packet
static void OnGatewayReceived(Ptr<const Packet> packet)
{
    ReceiveRecord record; //create record
    if (!readUplinkInfo(packet, record.deviceAddress, record.frameCounter)) //uplink check
    {
        return;
    }

    //get packet details and record them
    LoraTag tag;
    packet->PeekPacketTag(tag);
    record.sf = tag.GetSpreadingFactor();
    record.receivedTime = Simulator::Now().GetSeconds();
    record.channelFrequency = tag.GetFrequency();
    record.rssi = tag.GetReceivePower();
    // NEW: frame details logged in the LoED dataset format
    {
        Ptr<Packet> copy = packet->Copy();
        LorawanMacHeader macHeader;
        copy->RemoveHeader(macHeader);
        LoraFrameHeader frameHeader;
        frameHeader.SetAsUplink();
        copy->RemoveHeader(frameHeader);
        record.mtype = macHeader.GetFType();
        record.fport = frameHeader.GetFPort();
        // ns-3 does not add the 4-byte MIC; append placeholder bytes so sizes match real frames
        std::vector<uint8_t> bytes(packet->GetSize());
        packet->CopyData(bytes.data(), bytes.size());
        bytes.insert(bytes.end(), 4, 0);
        record.size = bytes.size();
        record.payloadBase64 = Base64(bytes);
    }

    // Same formula as ns-3's ADR: noise floor -174 dBm/Hz, 125 kHz bandwidth, 6 dB noise figure
    record.snr = record.rssi + 174 - 10 * std::log10(125000.0) - 6; // same as ns-3 AdrComponent::RxPowerToSNR (private there, so reproduced here)

    // NEW: attack frames are labelled from the attacker's own records (ground truth)
    std::map<uint64_t, AttackInfo>::iterator attack = attackPackets.find(packet->GetUid());
    if (attack != attackPackets.end())
    {
        record.isAttack = 1;
        record.attackType = attack->second.type;
        record.victimNode = attack->second.victimNode;
        record.trueNode = -1; // really sent by the attacker
        record.trueSentTime = attack->second.attackerSentTime;
        record.originalSentTime = attack->second.originalSentTime;
        record.trueX = attackerMobility->GetPosition().x;
        record.trueY = attackerMobility->GetPosition().y;
        record.trueZ = attackerMobility->GetPosition().z;
        record.trueGatewayDist = attackerMobility->GetDistanceFrom(gatewayMobility);
        receiveRecords.push_back(record);
        return; // do not touch the victim's transmission record
    }

    //add in ground truth values to the record from the transmittion records. IDS cannot see these, only for IDS evaluation.
    TransmitRecord* sentPacket = FindTransmitRecord(packet);
    record.isAttack = 0;
    record.attackType = "none";
    record.victimNode = -1;
    
    if (sentPacket != nullptr)
    {
        sentPacket->outcome = "received";
        record.trueNode = sentPacket->nodeId;
        record.trueSentTime = sentPacket->sentTime;
        record.originalSentTime = sentPacket->sentTime;
        record.trueX = sentPacket->x;
        record.trueY = sentPacket->y;
        record.trueZ = sentPacket->z;
        record.trueGatewayDist = sentPacket->gatewayDist;
    }
    else
    {
        record.trueNode = -1; // unknown sender (should not happen for benign traffic)
        record.trueSentTime = record.trueX = record.trueY = record.trueZ = record.trueGatewayDist = NAN;
        record.originalSentTime = NAN;
    }
    receiveRecords.push_back(record);
}

//when gateway loses a packet
static void OnGatewayLost(std::string reason, Ptr<const Packet> packet, uint32_t gatewayNodeId)
{
    if (attackPackets.count(packet->GetUid()) > 0)
    {
        return; // NEW: a lost attack frame says nothing about the real device's transmission
    }
    TransmitRecord* sentPacket = FindTransmitRecord(packet);
    if (sentPacket != nullptr && sentPacket->outcome == "pending") //if status has already been assigned, do not overwrite
    {
        sentPacket->outcome = reason;
    }
}

// -- Main -- //
int main(int argc, char* argv[])
{
    int nDevices = 50;
    double hours = 24; //number of hours to simulate
    double periodBetweenUploads = 600; //10 minutes between each upload, this is the period of time between each upload from the end device to the gateway
    bool verbose = false; //used for debugging.
    bool adr = true; //adaptive data rate on/off
    bool shadowing = true; //position-based obstacle packet loss.
    double fadingDb = 2; //per-packet random fading to mimic real loss. 0 = off.

    // variables to calibrate to reach desired packet loss.
    double speed = 0; // 0 = static, 0 = off.
    double halfSideLengthMeters = 3000; //half of the length of the sides of boundary rectangle
    
    // -- Calibration Measurements -- //
    // Speed | Side length | packet loss | Notes
    // 0     | 6000        | 0.52%       | static
    // 0.1   | 6000        | 10.16%      | mobile, mimic cattle real world movement speed.


    int runId = 1; //seed, change to get different random realisation. Keeping same results in same positions for nodes movement.
    std::string outDir = "."; // NEW: folder to write the CSV files into

    // NEW: attack settings (attack is OFF unless --attack is given)
    double jitterFraction = 0.2;     // NEW: +-20% random variation of each uplink interval
    double victimFraction = 0.1;     // share of devices that are attacked
    double attackStartHours = 6;     // attack windows start no earlier than this many hours
    double attackMinHours = 3;       // NEW: shortest attack window
    double attackMaxHours = 5;       // NEW: longest attack window (mean 4 h)
    double attackerX = 1500, attackerY = 2000; // transmitter site, 2.5 km from the gateway (typical device distance)
    double colliderX = 300, colliderY = 400;   // collider site, 500 m from the gateway

    // -- Arguments -- //
    CommandLine cmd(__FILE__);
    cmd.AddValue("nDevices", "Number of end devices", nDevices);
    cmd.AddValue("hours", "Simulated hours", hours);
    cmd.AddValue("period", "Seconds between uploads", periodBetweenUploads);
    cmd.AddValue("verbose", "Print ADR changes", verbose);
    cmd.AddValue("speed", "Speed of mobile devices in m/s (0 = static)", speed);
    cmd.AddValue("sideLength", "Half side length of the simulation area in meters", halfSideLengthMeters);
    cmd.AddValue("adr", "Enable ADR", adr);
    cmd.AddValue("shadowing", "Enable correlated shadowing", shadowing);
    cmd.AddValue("fadingStd", "Per-packet fading std dev in dB (0 = off)", fadingDb);
    cmd.AddValue("runId", "Random run number", runId);
    cmd.AddValue("outDir", "Folder for the CSV output files", outDir); // NEW
    cmd.AddValue("jitter", "Uplink interval jitter as a fraction of the period (0.2 = +-20%)", jitterFraction); // NEW
    cmd.AddValue("attack", "Attack type: none, replay or impersonation", attackMode); // NEW
    cmd.AddValue("victimFraction", "Fraction of devices attacked", victimFraction);
    cmd.AddValue("attackProb", "Probability each victim uplink inside its window is attacked", attackProb);
    cmd.AddValue("attackStart", "Earliest attack window start (hours)", attackStartHours);
    cmd.AddValue("attackMinHours", "Shortest attack window (hours)", attackMinHours);
    cmd.AddValue("attackMaxHours", "Longest attack window (hours)", attackMaxHours);
    cmd.AddValue("replayMinDelay", "Minimum replay delay (s)", replayMinDelay);
    cmd.AddValue("replayMaxDelay", "Maximum replay delay (s)", replayMaxDelay);
    cmd.AddValue("attackerX", "Attack transmitter x position (m)", attackerX);
    cmd.AddValue("attackerY", "Attack transmitter y position (m)", attackerY);
    cmd.AddValue("colliderX", "Collider x position (m)", colliderX);
    cmd.AddValue("colliderY", "Collider y position (m)", colliderY);
    cmd.Parse(argc, argv);
    NS_ABORT_MSG_IF(attackMode != "none" && attackMode != "replay" && attackMode != "impersonation",
                    "--attack must be none, replay or impersonation");
    attackStartTime = attackStartHours * 3600;
    uplinkPeriod = periodBetweenUploads;

    //randomisation for runs, uses runId, if kept same, same random realization will occur.
    RngSeedManager::SetSeed(1);
    RngSeedManager::SetRun(runId);

    // -- Debugging -- //
    if (verbose)
    {
        LogComponentEnable("ProjectSimulation", LOG_LEVEL_ALL);
        LogComponentEnableAll(LOG_PREFIX_NODE);
        LogComponentEnableAll(LOG_PREFIX_TIME);
    }

    //enable or disable ADR
    Config::SetDefault("ns3::EndDeviceLorawanMac::ADR", BooleanValue(adr)); 

    //NOTE: restored the 10 dB margin in adr-component.cc in the LoRaWAN module that was commented out.
    //this was done to mimic real world ADR deployments.

    // -- Wireless Channel Setup -- //
    //mimic real propogation loss with distance.
    Ptr<LogDistancePropagationLossModel> loss = CreateObject<LogDistancePropagationLossModel>();
    loss->SetPathLossExponent(3.76);
    loss->SetReference(1, 7.7);
    Ptr<PropagationLossModel> last = loss; //specify end of chain in applying effects.

    //if obstacle loss is enabled. 
    if (shadowing)
    {
        Ptr<CorrelatedShadowingPropagationLossModel> shadow = CreateObject<CorrelatedShadowingPropagationLossModel>();
        last->SetNext(shadow);
        last = shadow;
    }

    //random fading to mimic real world fluctuation.
    if (fadingDb > 0)
    {
        Ptr<NormalRandomVariable> fade = CreateObject<NormalRandomVariable>();
        fade->SetAttribute("Mean", DoubleValue(0.0));
        fade->SetAttribute("Variance", DoubleValue(fadingDb * fadingDb));
        fade->SetAttribute("Bound", DoubleValue(3 * fadingDb));
        Ptr<RandomPropagationLossModel> randomLoss = CreateObject<RandomPropagationLossModel>();
        randomLoss->SetAttribute("Variable", PointerValue(fade));
        last->SetNext(randomLoss);
    }

    Ptr<PropagationDelayModel> delay = CreateObject<ConstantSpeedPropagationDelayModel>();
    Ptr<LoraChannel> channel = CreateObject<LoraChannel>(loss, delay);

    // -- Helpers -- //
    MobilityHelper mobilityEd;
    MobilityHelper mobilityGw; //needed even though gateway is static, used to place at a point.
    mobilityEd.SetPositionAllocator("ns3::RandomRectanglePositionAllocator",
        "X",
        PointerValue(CreateObjectWithAttributes<UniformRandomVariable>(
            "Min",
            DoubleValue(-halfSideLengthMeters),
            "Max",
            DoubleValue(halfSideLengthMeters))),
        "Y",
        PointerValue(CreateObjectWithAttributes<UniformRandomVariable>(
            "Min",
            DoubleValue(-halfSideLengthMeters),
            "Max",
        DoubleValue(halfSideLengthMeters))));

    // Create the LoraPhyHelper
    LoraPhyHelper phyHelper = LoraPhyHelper();
    phyHelper.SetChannel(channel);

    // Create the LorawanMacHelper
    LorawanMacHelper macHelper = LorawanMacHelper();

    // Create the LoraHelper
    LoraHelper helper = LoraHelper();
    // NEW: ns-3's built-in packet tracker is not used any more. It aborts when it sees a frame it
    // did not register (our attack frames), and our own TX/RX logs give the same counts.
    // helper.EnablePacketTracking();

    // -- setup single gateway --//
    NodeContainer gateways;
    gateways.Create(1);
    mobilityGw.Install(gateways);
    gateways.Get(0)->GetObject<MobilityModel>()->SetPosition(Vector(0, 0, 15)); //Assume gateway is elevated 15 m above ground, this is the z coordinate.
    gatewayMobility = gateways.Get(0)->GetObject<MobilityModel>(); // NEW: remembered for distance logging

    phyHelper.SetDeviceType(LoraPhyHelper::GW);
    macHelper.SetDeviceType(LorawanMacHelper::GW);
    helper.Install(phyHelper, macHelper, gateways);

    // -- setup end devices --//
    NodeContainer endDevices;
    endDevices.Create(nDevices);

    if (speed == 0)
    {
        mobilityEd.SetMobilityModel("ns3::ConstantPositionMobilityModel");
    }
    else
    {
        std::ostringstream speedStr;
        speedStr << "ns3::ConstantRandomVariable[Constant=" << speed << "]";
        mobilityEd.SetMobilityModel(
            "ns3::RandomWalk2dMobilityModel",
            "Bounds",
            RectangleValue(Rectangle(-halfSideLengthMeters, halfSideLengthMeters, -halfSideLengthMeters, halfSideLengthMeters)),
            "Speed",
            StringValue(speedStr.str()),
            "Distance",
            DoubleValue(500), //walk 500 m, then pick a new random direction, should this be shorter?
            "Mode",
            StringValue("Distance") //if not specified, nodes move every 1 second instead
        ); 
    }    

    mobilityEd.Install(endDevices); //install mobility model on end devices.

    //gives out addresses to nodes, the idenfities made by this block are the addresses mimiced during impersonation attack.
    Ptr<LoraDeviceAddressGenerator> addrGen = CreateObject<LoraDeviceAddressGenerator>(54, 1864);
    phyHelper.SetDeviceType(LoraPhyHelper::ED);
    macHelper.SetDeviceType(LorawanMacHelper::ED_A); // class A LoRaWAN device
    macHelper.SetAddressGenerator(addrGen);
    macHelper.SetRegion(LorawanMacHelper::EU);
    helper.Install(phyHelper, macHelper, endDevices);

    //assign end devices a plausible spreading factor based on its signal strength from gateway (therefore shadowing is accounted for).
    LorawanMacHelper::SetSpreadingFactorsUp(endDevices, gateways, channel);

    // -- simulate traffic -- //
    // NEW: jittered periodic uplinks instead of ns-3's fixed-interval PeriodicSender.
    // Each device starts at a random time in its first period, then waits period +- jitter.
    endDevicesList = endDevices;
    trafficPeriod = periodBetweenUploads;
    trafficJitter = jitterFraction;
    trafficStopTime = hours * 3600;
    trafficRng = CreateObjectWithAttributes<UniformRandomVariable>("Stream", IntegerValue(2000)); // fixed stream
    for (uint32_t i = 0; i < endDevices.GetN(); ++i)
    {
        Simulator::Schedule(Seconds(trafficRng->GetValue(0, periodBetweenUploads)), &SendUplink, i);
    }

    // -- Network Server -- //
    //create network server node
    Ptr<Node> networkServer = CreateObject<Node>();

    //setup wired connection factory.
    PointToPointHelper p2p;
    p2p.SetDeviceAttribute("DataRate", StringValue("5Mbps"));
    p2p.SetChannelAttribute("Delay", StringValue("2ms"));

    //run cables between gateway and network server (point to point network).
    //Get(0) is server end, Get(1) is the gateway end.
    P2PGwRegistration_t gwRegistration;
    for (auto gw = gateways.Begin(); gw != gateways.End(); ++gw) //supports multiple gateways, but need only 1 for now.
    {
        auto container = p2p.Install(networkServer, *gw);
        auto serverP2PNetDev = DynamicCast<PointToPointNetDevice>(container.Get(0));
        gwRegistration.emplace_back(serverP2PNetDev, *gw);
    }

    //allow ADR on server and run it.
    NetworkServerHelper networkServerHelper;
    networkServerHelper.EnableAdr(adr);
    networkServerHelper.SetAdr("ns3::AdrComponent");
    networkServerHelper.SetGatewaysP2P(gwRegistration);
    networkServerHelper.SetEndDevices(endDevices);
    networkServerHelper.Install(networkServer);

    //tells gateway to relay packets through physical cable to server, and commands from server to gateway.
    ForwarderHelper forwarderHelper;
    forwarderHelper.Install(gateways);

    // -- debugging traces -- //
    Config::ConnectWithoutContext(
        "/NodeList/*/DeviceList/0/$ns3::LoraNetDevice/Mac/$ns3::EndDeviceLorawanMac/TxPower",
        MakeCallback(&OnTxPowerChange));
    Config::ConnectWithoutContext(
        "/NodeList/*/DeviceList/0/$ns3::LoraNetDevice/Mac/$ns3::EndDeviceLorawanMac/DataRate",
        MakeCallback(&OnDataRateChange));

    // -- NEW: connect CSV logging callbacks -- //
    endDevicesList = endDevices;
    for (uint32_t i = 0; i < endDevices.GetN(); ++i)
    {
        Ptr<EndDeviceLorawanMac> mac = DynamicCast<EndDeviceLorawanMac>(
            DynamicCast<LoraNetDevice>(endDevices.Get(i)->GetDevice(0))->GetMac());
        addressToNode[mac->GetDeviceAddress().Get()] = i; // which address belongs to which node
        mac->TraceConnectWithoutContext("SentNewPacket", MakeBoundCallback(&OnDeviceSent, i));
    }
    Ptr<LoraNetDevice> gatewayDevice = DynamicCast<LoraNetDevice>(gateways.Get(0)->GetDevice(0));
    gatewayDevice->GetMac()->TraceConnectWithoutContext("ReceivedPacket", MakeCallback(&OnGatewayReceived));
    Ptr<LoraPhy> gatewayPhy = gatewayDevice->GetPhy();
    gatewayPhy->TraceConnectWithoutContext("LostPacketBecauseUnderSensitivity",
        MakeBoundCallback(&OnGatewayLost, std::string("lost_under_sensitivity")));
    gatewayPhy->TraceConnectWithoutContext("LostPacketBecauseInterference",
        MakeBoundCallback(&OnGatewayLost, std::string("lost_interference")));
    gatewayPhy->TraceConnectWithoutContext("LostPacketBecauseNoMoreReceivers",
        MakeBoundCallback(&OnGatewayLost, std::string("lost_no_demodulator")));
    gatewayPhy->TraceConnectWithoutContext("NoReceptionBecauseTransmitting",
        MakeBoundCallback(&OnGatewayLost, std::string("lost_gw_transmitting")));

    // -- NEW: attacker setup (only if an attack is enabled) -- //
    // Created AFTER all benign parts so the benign random numbers are unchanged.
    if (attackMode != "none")
    {
        // Attacker's own random numbers on a FIXED stream, set at creation. This (a) gives the same
        // victims in static and mobile runs and (b) does not use up one of ns-3's automatically
        // numbered streams. The shadowing model creates new random generators during the run as
        // nodes move into new areas, so taking an automatic number here would change the shadowing
        // seen by mobile nodes, even before the attack starts.
        attackRng = CreateObjectWithAttributes<UniformRandomVariable>("Stream", IntegerValue(1000));

        // Pick the victims
        uint32_t nVictims = std::max(1, (int)std::round(victimFraction * nDevices));
        while (victimNodes.size() < nVictims)
        {
            victimNodes.insert(attackRng->GetInteger(0, nDevices - 1));
        }

        // One sustained attack window per victim: random duration, random start, ends before the run does
        for (uint32_t v : victimNodes)
        {
            double duration = attackRng->GetValue(attackMinHours, attackMaxHours) * 3600;
            double latestStart = std::max(attackStartTime, hours * 3600 - duration);
            double start = attackRng->GetValue(attackStartTime, latestStart);
            attackWindows[v] = {start, start + duration};
        }

        // Two attacker sites, each one node with a send-only radio
        attackerMobility = CreateObject<ConstantPositionMobilityModel>();
        attackerMobility->SetPosition(Vector(attackerX, attackerY, 1.5));
        colliderMobility = CreateObject<ConstantPositionMobilityModel>();
        colliderMobility->SetPosition(Vector(colliderX, colliderY, 1.5));
        for (int r = 0; r < 2; ++r)
        {
            Ptr<MobilityModel> site = (r == 0) ? colliderMobility : attackerMobility;
            Ptr<Node> attackerNode = CreateObject<Node>();
            attackerNode->AggregateObject(site);
            Ptr<LoraNetDevice> device = CreateObject<LoraNetDevice>();
            Ptr<SimpleEndDeviceLoraPhy> phy = CreateObject<SimpleEndDeviceLoraPhy>();
            phy->SetChannel(channel); // can transmit on the channel...
            phy->SetMobility(site);
            phy->SetDevice(device);   // ...but is not added as a receiver
            device->SetPhy(phy);
            attackerNode->AddDevice(device);
            (r == 0 ? jammerPhy : attackerPhy) = phy;
        }

        // Watch every victim's uplinks
        for (uint32_t v : victimNodes)
        {
            Ptr<EndDeviceLorawanMac> mac = DynamicCast<EndDeviceLorawanMac>(
                DynamicCast<LoraNetDevice>(endDevices.Get(v)->GetDevice(0))->GetMac());
            mac->TraceConnectWithoutContext("SentNewPacket", MakeBoundCallback(&OnVictimSent, v));
        }
    }

    // -- run simulation -- //

    //run simulation with set time to simulate, along with short buffer to ensure last packets arrive.
    Simulator::Stop(Hours(hours) + Seconds(10));
    Simulator::Run();

    // NEW: summary computed from our own logs (benign device traffic only)
    double sent = transmitRecords.size();
    double received = 0;
    std::map<std::string, uint32_t> lossReasons;
    for (TransmitRecord& r : transmitRecords)
    {
        if (r.outcome == "pending")
        {
            r.outcome = "lost_other"; // lost with no trace event
        }
        if (r.outcome == "received")
        {
            received++;
        }
        else
        {
            lossReasons[r.outcome]++;
        }
    }

    //print to console.
    std::cout << "speed=" << speed << " sideLength=" << halfSideLengthMeters << " adr=" << adr
              << " run=" << runId << " attack=" << attackMode << "  sent=" << sent << " received=" << received
              << " loss=" << (sent > 0 ? 100.0 * (1 - received / sent) : 0) << "%" << std::endl;
    for (auto& reason : lossReasons)
    {
        std::cout << "    " << reason.first << ": " << reason.second << std::endl;
    }

    // -- NEW: attack summary -- //
    if (attackMode != "none")
    {
        uint32_t attacksReceived = 0;
        for (ReceiveRecord& r : receiveRecords)
        {
            attacksReceived += r.isAttack;
        }
        for (auto& w : attackWindows)
        {
            std::cout << "    victim " << w.first << ": attacked from " << w.second.first / 3600 << " h to "
                      << w.second.second / 3600 << " h" << std::endl;
        }
        std::cout << "  attack=" << attackMode << " victims=" << victimNodes.size()
                  << " jams=" << jamsSent << " replays_sent=" << replaysSent
                  << " forged_sent=" << forgedSent << " attack_frames_received=" << attacksReceived
                  << std::endl;
    }

    // -- NEW: write CSV files -- //
    std::ostringstream fileTag;
    fileTag << "speed" << speed << "_side" << halfSideLengthMeters << "_run" << runId << "_attack-" << attackMode;
    std::string txPath = outDir + "/tx_" + fileTag.str() + ".csv";
    std::string rxPath = outDir + "/rx_" + fileTag.str() + ".csv";

    // TX log: every real device transmission and its fate (ground truth, never IDS input)
    std::ofstream txFile(txPath);
    txFile.precision(10); // keeps millisecond precision for times up to 24 h
    txFile << "run_id,speed,side_length,attack,sent_time,node_id,device_address,frame_counter,sf,"
              "transmit_power_dbm,x,y,z,gateway_dist_m,is_victim,outcome\n";
    for (TransmitRecord& r : transmitRecords)
    {
        txFile << runId << "," << speed << "," << halfSideLengthMeters << "," << attackMode << ","
               << r.sentTime << "," << r.nodeId << "," << r.deviceAddress << "," << r.frameCounter << ","
               << unsigned(r.sf) << "," << r.transmitPower << "," << r.x << "," << r.y << "," << r.z << ","
               << r.gatewayDist << "," << victimNodes.count(r.nodeId) << "," << r.outcome << "\n";
    }
    txFile.close();

    // RX log in the format of the LoED dataset (Bhatia et al., 2020): the same 15 columns, in the
    // same order and units. Then extra columns: run settings, receive time in seconds, and the
    // ground truth (gt_...), which real datasets do not have and the IDS must not use.
    // Like real gateways, RSSI is logged in whole dBm and SNR in 0.1 dB steps.
    std::ofstream rxFile(rxPath);
    rxFile << "time,device_address,physical_payload,gateway,crc_status,frequency,spreading_factor,"
              "bandwidth,code_rate,rssi,snr,size,mtype,fcnt,fport,"
              "run_id,speed,side_length,attack,received_time,"
              "gt_true_node,gt_true_sent_time,gt_original_sent_time,gt_true_x,gt_true_y,gt_true_z,"
              "gt_true_gateway_dist_m,gt_is_attack,gt_attack_type,gt_victim_node\n";
    for (ReceiveRecord& r : receiveRecords)
    {
        // "time": UTC timestamp with nanoseconds, simulation start taken as 2026-01-01 00:00:00
        int64_t nanos = (int64_t)std::llround(r.receivedTime * 1e9);
        int64_t secs = nanos / 1000000000;
        char timeText[48];
        std::snprintf(timeText, sizeof(timeText), "2026-01-%02dT%02d:%02d:%02d.%09dZ",
                      (int)(1 + secs / 86400), (int)((secs / 3600) % 24), (int)((secs / 60) % 60),
                      (int)(secs % 60), (int)(nanos % 1000000000));
        char addressText[16];
        std::snprintf(addressText, sizeof(addressText), "%08x", r.deviceAddress); // lowercase hex
        char mtypeText[8];
        std::snprintf(mtypeText, sizeof(mtypeText), "%d%d%d", (r.mtype >> 2) & 1, (r.mtype >> 1) & 1, r.mtype & 1); // binary, e.g. 010

        rxFile << timeText << "," << addressText << "," << r.payloadBase64 << ","
               << "0000000000000001,1,"                                  // gateway, crc_status (1 = OK)
               << (uint32_t)r.channelFrequency << "," << unsigned(r.sf) << ",125,4/5,"
               << std::lround(r.rssi) << ","                             // rssi: whole dBm
               << std::setprecision(6) << std::round(r.snr * 10) / 10 + 0.0 << "," // snr: 0.1 dB (+ 0.0 turns "-0" into "0")
               << r.size << "," << mtypeText << "," << r.frameCounter << "," << unsigned(r.fport) << ",";
        rxFile << runId << "," << speed << "," << halfSideLengthMeters << "," << attackMode << ","
               << std::setprecision(10) << r.receivedTime << ","
               << r.trueNode << "," << r.trueSentTime << "," << r.originalSentTime << ","
               << r.trueX << "," << r.trueY << "," << r.trueZ << "," << r.trueGatewayDist << ","
               << r.isAttack << "," << r.attackType << "," << r.victimNode << "\n";
    }
    rxFile.close();
    std::cout << "  wrote " << txPath << " (" << transmitRecords.size() << " rows) and " << rxPath
              << " (" << receiveRecords.size() << " rows)" << std::endl;

    //end simulation and end program.
    Simulator::Destroy();
    return 0;
}