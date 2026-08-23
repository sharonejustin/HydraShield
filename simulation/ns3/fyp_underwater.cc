/*
 * fyp_underwater.cc
 *
 * HydraShield FYP - Member 3 Simulation & Channel Physics
 *
 * 20-node underwater acoustic network with configurable attacks.
 *
 * Topology (20 nodes):
 *
 *   Layer 3 (z=-80m) SENSORS:       Nodes 0-9
 *   Layer 2 (z=-50m) RELAYS:        Nodes 10-14
 *   Layer 1 (z=-20m) CLUSTER HEADS: Nodes 15-18
 *   Layer 0 (z=0m)   SURFACE BUOY:  Node 19
 *
 * Traffic flow:
 *   Sensors -> nearest Relay -> nearest Cluster Head -> Buoy
 *
 * Attack modes (command line):
 *   --enableJamming=1    : jammer node floods network
 *   --enableDropAttack=1 : malicious relay drops packets
 *
 * Usage:
 *   ./ns3 run FypUnderwater
 *   ./ns3 run "FypUnderwater --enableJamming=1 --jammerNode=9"
 *   ./ns3 run "FypUnderwater --enableDropAttack=1 --dropNode=10 --dropRate=0.5"
 */

#include "ns3/core-module.h"
#include "ns3/network-module.h"
#include "ns3/mobility-module.h"
#include "ns3/applications-module.h"
#include "ns3/aqua-sim-ng-module.h"
#include "ns3/aqua-sim-propagation.h"

#include <iostream>
#include <fstream>

using namespace ns3;

NS_LOG_COMPONENT_DEFINE("FypUnderwater");

int
main(int argc, char *argv[])
{
    /*
     * ======================================================
     * Simulation Parameters
     * ======================================================
     */

    double simStop        = 60.0;
    double txRange        = 200.0;
    double txPower        = 20.0;
    uint32_t packetSize   = 50;
    std::string dataRate  = "8kbps";
    uint32_t seed         = 1;

    /* Attack parameters */
    bool enableJamming    = false;
    uint32_t jammerNode   = 9;
    double jamStart       = 10.0;
    double jamEnd         = 50.0;
    double jamFreq        = 0.5;

    bool enableDropAttack = false;
    uint32_t dropNode     = 10;
    double dropRate       = 0.5;

    CommandLine cmd;
    cmd.AddValue("simStop",          "Simulation duration (s)",       simStop);
    cmd.AddValue("txRange",          "Transmission range (m)",        txRange);
    cmd.AddValue("txPower",          "Transmission power (W)",        txPower);
    cmd.AddValue("packetSize",       "Packet size (bytes)",           packetSize);
    cmd.AddValue("seed",             "Random seed",                   seed);
    cmd.AddValue("enableJamming",    "Enable jamming attack",         enableJamming);
    cmd.AddValue("jammerNode",       "Jammer node index",             jammerNode);
    cmd.AddValue("jamStart",         "Jamming start time (s)",        jamStart);
    cmd.AddValue("jamEnd",           "Jamming end time (s)",          jamEnd);
    cmd.AddValue("jamFreq",          "Jamming frequency (s)",         jamFreq);
    cmd.AddValue("enableDropAttack", "Enable selective forwarding",   enableDropAttack);
    cmd.AddValue("dropNode",         "Drop attack node index",        dropNode);
    cmd.AddValue("dropRate",         "Drop probability (0-1)",        dropRate);
    cmd.Parse(argc, argv);

    RngSeedManager::SetSeed(seed);


    /*
     * ======================================================
     * Print Configuration
     * ======================================================
     */

    std::cout << std::endl;
    std::cout << "================================================" << std::endl;
    std::cout << " HYDRASHIELD - Underwater Network Simulation" << std::endl;
    std::cout << "================================================" << std::endl;
    std::cout << std::endl;
    std::cout << "  Simulation time : " << simStop << " s" << std::endl;
    std::cout << "  TX range        : " << txRange << " m" << std::endl;
    std::cout << "  TX power        : " << txPower << " W" << std::endl;
    std::cout << "  Packet size     : " << packetSize << " B" << std::endl;
    std::cout << "  Seed            : " << seed << std::endl;

    if (enableJamming)
    {
        std::cout << std::endl;
        std::cout << "  [ATTACK] Jamming ENABLED" << std::endl;
        std::cout << "    Jammer node   : " << jammerNode << std::endl;
        std::cout << "    Jam start     : " << jamStart << " s" << std::endl;
        std::cout << "    Jam end       : " << jamEnd << " s" << std::endl;
        std::cout << "    Jam frequency : " << jamFreq << " s" << std::endl;
    }

    if (enableDropAttack)
    {
        std::cout << std::endl;
        std::cout << "  [ATTACK] Selective Forwarding ENABLED" << std::endl;
        std::cout << "    Drop node     : " << dropNode << std::endl;
        std::cout << "    Drop rate     : " << dropRate << std::endl;
    }

    std::cout << std::endl;


    /*
     * ======================================================
     * Create 20 Nodes
     * ======================================================
     */

    uint32_t nNodes = 20;

    NodeContainer nodes;
    nodes.Create(nNodes);

    PacketSocketHelper socketHelper;
    socketHelper.Install(nodes);


    /*
     * ======================================================
     * Aqua-Sim Channel & Propagation
     * ======================================================
     *
     * Using AquaSimRangePropagation with Rayleigh
     * attenuation and Urick acoustic model.
     *
     * BELLHOP integration is documented separately.
     */

    AquaSimChannelHelper channel =
        AquaSimChannelHelper::Default();

    channel.SetPropagation(
        "ns3::AquaSimRangePropagation");

    AquaSimHelper aquaSim =
        AquaSimHelper::Default();

    aquaSim.SetChannel(channel.Create());


    /*
     * ======================================================
     * MAC Layer - ALOHA
     * ======================================================
     */

    aquaSim.SetMac(
        "ns3::AquaSimAloha",
        "AckOn",      IntegerValue(0),
        "MinBackoff",  DoubleValue(0.0),
        "MaxBackoff",  DoubleValue(1.5));


    /*
     * ======================================================
     * Routing - Dummy
     * ======================================================
     *
     * We explicitly control packet destinations.
     */

    aquaSim.SetRouting("ns3::AquaSimRoutingDummy");


    /*
     * ======================================================
     * PHY
     * ======================================================
     */

    aquaSim.SetPhy(
        "ns3::AquaSimPhyCmn",
        "PT", DoubleValue(txPower));


    /*
     * ======================================================
     * Create Devices
     * ======================================================
     */

    NetDeviceContainer devices;

    for (NodeContainer::Iterator i = nodes.Begin();
         i != nodes.End(); ++i)
    {
        Ptr<AquaSimNetDevice> dev =
            CreateObject<AquaSimNetDevice>();

        devices.Add(aquaSim.Create(*i, dev));

        dev->GetPhy()->SetTransRange(txRange);
    }


    /*
     * ======================================================
     * Node Positions (3D underwater topology)
     * ======================================================
     *
     * Sensors (0-9):         z = -80m, spread on sea floor
     * Relays (10-14):        z = -50m, intermediate layer
     * Cluster Heads (15-18): z = -20m, near surface
     * Surface Buoy (19):     z = 0m
     */

    Ptr<ListPositionAllocator> pos =
        CreateObject<ListPositionAllocator>();

    /* Sensors: 10 nodes spread across the sea floor */
    pos->Add(Vector(-80.0, -40.0, -80.0));   // Node 0
    pos->Add(Vector(-40.0, -40.0, -80.0));   // Node 1
    pos->Add(Vector(  0.0, -40.0, -80.0));   // Node 2
    pos->Add(Vector( 40.0, -40.0, -80.0));   // Node 3
    pos->Add(Vector( 80.0, -40.0, -80.0));   // Node 4
    pos->Add(Vector(-80.0,  40.0, -80.0));   // Node 5
    pos->Add(Vector(-40.0,  40.0, -80.0));   // Node 6
    pos->Add(Vector(  0.0,  40.0, -80.0));   // Node 7
    pos->Add(Vector( 40.0,  40.0, -80.0));   // Node 8
    pos->Add(Vector( 80.0,  40.0, -80.0));   // Node 9

    /* Relays: 5 nodes at intermediate depth */
    pos->Add(Vector(-60.0,   0.0, -50.0));   // Node 10
    pos->Add(Vector(-20.0,   0.0, -50.0));   // Node 11
    pos->Add(Vector( 20.0,   0.0, -50.0));   // Node 12
    pos->Add(Vector( 60.0,   0.0, -50.0));   // Node 13
    pos->Add(Vector(  0.0,  30.0, -50.0));   // Node 14

    /* Cluster Heads: 4 nodes near surface */
    pos->Add(Vector(-40.0,   0.0, -20.0));   // Node 15
    pos->Add(Vector( 40.0,   0.0, -20.0));   // Node 16
    pos->Add(Vector(  0.0, -20.0, -20.0));   // Node 17
    pos->Add(Vector(  0.0,  20.0, -20.0));   // Node 18

    /* Surface Buoy */
    pos->Add(Vector(  0.0,   0.0,   0.0));   // Node 19

    MobilityHelper mobility;
    mobility.SetPositionAllocator(pos);
    mobility.SetMobilityModel(
        "ns3::ConstantPositionMobilityModel");
    mobility.Install(nodes);


    /*
     * ======================================================
     * Print Topology
     * ======================================================
     */

    const char* roles[] = {
        "SENSOR", "SENSOR", "SENSOR", "SENSOR", "SENSOR",
        "SENSOR", "SENSOR", "SENSOR", "SENSOR", "SENSOR",
        "RELAY",  "RELAY",  "RELAY",  "RELAY",  "RELAY",
        "CH",     "CH",     "CH",     "CH",
        "BUOY"
    };

    std::cout << "============ TOPOLOGY ============" << std::endl;

    for (uint32_t n = 0; n < nNodes; n++)
    {
        Ptr<MobilityModel> mm =
            nodes.Get(n)->GetObject<MobilityModel>();
        Vector p = mm->GetPosition();

        std::cout << "  Node " << n
                  << " [" << roles[n] << "]"
                  << " (" << p.x << ", "
                  << p.y << ", " << p.z << ")"
                  << std::endl;
    }

    std::cout << "==================================" << std::endl;
    std::cout << std::endl;


    /*
     * ======================================================
     * Traffic Flows
     * ======================================================
     *
     * Sensor -> nearest Relay -> nearest CH -> Buoy
     *
     * Mapping:
     *   Sensors 0,1,5 -> Relay 10 -> CH 15 -> Buoy 19
     *   Sensors 2,6   -> Relay 11 -> CH 17 -> Buoy 19
     *   Sensors 8     -> Relay 12 -> CH 17 -> Buoy 19
     *   Sensors 3,4,9 -> Relay 13 -> CH 16 -> Buoy 19
     *   Sensor 7      -> Relay 14 -> CH 18 -> Buoy 19
     */

    struct FlowPair {
        uint32_t src;
        uint32_t dst;
        double start;
    };

    FlowPair flows[] = {
        /* Sensors to Relays */
        { 0, 10, 1.0},
        { 1, 10, 1.0},
        { 2, 11, 1.0},
        { 3, 13, 1.0},
        { 4, 13, 1.0},
        { 5, 10, 1.0},
        { 6, 11, 1.5},
        { 7, 14, 1.0},
        { 8, 12, 1.5},
        { 9, 13, 1.0},

        /* Relays to Cluster Heads */
        {10, 15, 3.0},
        {11, 17, 3.0},
        {12, 17, 3.5},
        {13, 16, 3.0},
        {14, 18, 3.0},

        /* Cluster Heads to Buoy */
        {15, 19, 5.0},
        {16, 19, 5.0},
        {17, 19, 5.5},
        {18, 19, 5.0},
    };

    uint32_t nFlows = sizeof(flows) / sizeof(flows[0]);

    std::cout << "========== TRAFFIC FLOWS =========" << std::endl;

    TypeId psfid =
        TypeId::LookupByName("ns3::PacketSocketFactory");

    for (uint32_t f = 0; f < nFlows; f++)
    {
        /* Create socket address */
        PacketSocketAddress sockAddr;
        sockAddr.SetAllDevices();
        sockAddr.SetPhysicalAddress(
            devices.Get(flows[f].dst)->GetAddress());
        sockAddr.SetProtocol(0);

        /* Create receiver socket */
        Ptr<Socket> recvSock =
            Socket::CreateSocket(
                nodes.Get(flows[f].dst), psfid);
        recvSock->Bind(sockAddr);

        /* Create sender application */
        OnOffHelper app(
            "ns3::PacketSocketFactory",
            Address(sockAddr));

        app.SetAttribute(
            "OnTime",
            StringValue(
                "ns3::ConstantRandomVariable[Constant=1]"));
        app.SetAttribute(
            "OffTime",
            StringValue(
                "ns3::ConstantRandomVariable[Constant=0]"));
        app.SetAttribute(
            "DataRate",
            DataRateValue(DataRate(dataRate)));
        app.SetAttribute(
            "PacketSize",
            UintegerValue(packetSize));

        ApplicationContainer appCon =
            app.Install(nodes.Get(flows[f].src));

        appCon.Start(Seconds(flows[f].start));
        appCon.Stop(Seconds(simStop));

        std::cout << "  Node " << flows[f].src
                  << " [" << roles[flows[f].src] << "]"
                  << " -> Node " << flows[f].dst
                  << " [" << roles[flows[f].dst] << "]"
                  << " (start=" << flows[f].start << "s)"
                  << std::endl;
    }

    std::cout << "==================================" << std::endl;
    std::cout << std::endl;


    /*
     * ======================================================
     * Attack: Jamming (DoS)
     * ======================================================
     *
     * Uses Aqua-Sim-NG built-in AquaSimAttackDos.
     * Jammer node floods the acoustic channel with
     * broadcast packets.
     */

    if (enableJamming && jammerNode < nNodes)
    {
        std::cout << "[ATTACK] Configuring JAMMER on Node "
                  << jammerNode << std::endl;

        Ptr<AquaSimNetDevice> jamDev =
            DynamicCast<AquaSimNetDevice>(
                devices.Get(jammerNode));

        Ptr<AquaSimAttackDos> dosAttack =
            CreateObject<AquaSimAttackDos>();

        dosAttack->SetSendFrequency(jamFreq);
        dosAttack->SetDestAddress(
            AquaSimAddress::GetBroadcast());
        dosAttack->SetPacketSize(100);

        jamDev->SetAttackModel(dosAttack);

        std::cout << "[ATTACK] Jammer configured." << std::endl;
        std::cout << std::endl;
    }


    /*
     * ======================================================
     * Attack: Selective Forwarding
     * ======================================================
     *
     * Uses Aqua-Sim-NG built-in AquaSimAttackSelective.
     * Malicious relay drops a fraction of packets.
     */

    if (enableDropAttack && dropNode < nNodes)
    {
        std::cout << "[ATTACK] Configuring DROP on Node "
                  << dropNode << std::endl;

        Ptr<AquaSimNetDevice> dropDev =
            DynamicCast<AquaSimNetDevice>(
                devices.Get(dropNode));

        Ptr<AquaSimAttackSelective> selAttack =
            CreateObject<AquaSimAttackSelective>();

        selAttack->SetDropFrequency(dropRate);

        dropDev->SetAttackModel(selAttack);

        std::cout << "[ATTACK] Drop attack configured." << std::endl;
        std::cout << std::endl;
    }


    /*
     * ======================================================
     * Run Simulation
     * ======================================================
     */

    Packet::EnablePrinting();

    Simulator::Stop(Seconds(simStop));

    /* ASCII trace */
    std::ofstream ascii("fyp-underwater-trace.asc");
    if (!ascii.is_open())
    {
        NS_FATAL_ERROR("Could not open trace file.");
    }
    aquaSim.EnableAsciiAll(ascii);

    std::cout << "Running simulation..." << std::endl;
    std::cout << std::endl;

    Simulator::Run();


    /*
     * ======================================================
     * Statistics
     * ======================================================
     */

    std::cout << std::endl;
    std::cout << "======= CHANNEL STATISTICS =======" << std::endl;
    aquaSim.GetChannel()->PrintCounters();

    Simulator::Destroy();
    ascii.close();

    std::cout << std::endl;
    std::cout << "Simulation finished." << std::endl;
    std::cout << "Trace: fyp-underwater-trace.asc" << std::endl;
    std::cout << std::endl;

    return 0;
}
