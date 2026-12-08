// Controlled 802.11p broadcast trace generator. OCB and ad-hoc MAC are distinct models.
#include "ns3/core-module.h"
#include "ns3/network-module.h"
#include "ns3/internet-module.h"
#include "ns3/mobility-module.h"
#include "ns3/wifi-module.h"
#ifdef DIRNA_USE_OCB
#include "ns3/wave-module.h"
#endif
#include <fstream>
#include <sstream>
#include <vector>
#include <string>
#include <stdexcept>
#include <iostream>
using namespace ns3;
static std::ofstream txLog,rxLog;
static uint64_t serial=0;
static void Send(Ptr<Socket> socket,uint32_t ident,uint32_t nonce,int64_t stamp,std::string kind){
    uint64_t id=++serial;
    auto now=Simulator::Now().GetMicroSeconds();
    std::ostringstream s;
    s<<id<<" "<<ident<<" "<<nonce<<" "<<stamp<<" "<<kind;
    std::string body=s.str();body.resize(300,' ');
    auto p=Create<Packet>(reinterpret_cast<const uint8_t*>(body.data()),body.size());
    bool ok=socket->Send(p)==300;
    txLog<<id<<","<<ident<<","<<nonce<<","<<stamp<<","<<kind<<","<<now<<","<<ok<<"\n";
}
static void Receive(Ptr<Socket> socket){
    while(auto p=socket->Recv()){
        std::vector<uint8_t> b(p->GetSize());
        p->CopyData(b.data(),b.size());
        std::istringstream s(std::string(b.begin(),b.end()));
        uint64_t id;uint32_t ident,nonce;int64_t stamp;std::string kind;
        if(!(s>>id>>ident>>nonce>>stamp>>kind))throw std::runtime_error("invalid packet");
        rxLog<<id<<","<<ident<<","<<nonce<<","<<stamp<<","<<kind<<","<<Simulator::Now().GetMicroSeconds()<<"\n";
    }
}
int main(int argc,char**argv){
    uint32_t n=48,seed=1,stress=0;
    std::string prefix="trace";
    CommandLine cmd(__FILE__);
    cmd.AddValue("n","number of moving vehicles",n);
    cmd.AddValue("seed","replicate seed",seed);
    cmd.AddValue("stress","authenticated stress fixture",stress);
    cmd.AddValue("prefix","CSV output prefix",prefix);
    cmd.Parse(argc,argv);
    std::cerr<<"initializing n="<<n<<", seed="<<seed<<", stress="<<stress<<"\n";
    RngSeedManager::SetSeed(12345);RngSeedManager::SetRun(seed);
    NodeContainer nodes;nodes.Create(n+1);
    auto rng=CreateObject<UniformRandomVariable>();rng->SetStream(991);
    auto positions=CreateObject<ListPositionAllocator>();
    positions->Add(Vector(0,0,2));
    std::vector<double> speeds;
    for(uint32_t i=1;i<=n;++i){
        positions->Add(Vector(rng->GetValue(-350,150),i%2?3.5:-3.5,1.5));
        speeds.push_back(rng->GetValue(15,30));
    }
    MobilityHelper mobility;
    mobility.SetPositionAllocator(positions);
    mobility.SetMobilityModel("ns3::ConstantVelocityMobilityModel");
    mobility.Install(nodes);
    for(uint32_t i=1;i<=n;++i){
        auto m=nodes.Get(i)->GetObject<ConstantVelocityMobilityModel>();
        if(!m)throw std::runtime_error("missing mobility model");
        m->SetVelocity(Vector(speeds.at(i-1),0,0));
    }
    std::cerr<<"mobility ready\n";
    YansWifiPhyHelper phy;
    YansWifiChannelHelper channel;
    channel.SetPropagationDelay("ns3::ConstantSpeedPropagationDelayModel");
    channel.AddPropagationLoss("ns3::LogDistancePropagationLossModel",
       "Exponent",DoubleValue(2.7),"ReferenceLoss",DoubleValue(47.86));
    phy.SetChannel(channel.Create());
    phy.Set("TxPowerStart",DoubleValue(20));phy.Set("TxPowerEnd",DoubleValue(20));
#ifdef DIRNA_USE_OCB
    auto mac=NqosWaveMacHelper::Default();
    auto wifi=Wifi80211pHelper::Default();
    std::cerr<<"MAC=OCB\n";
#else
    WifiMacHelper mac;mac.SetType("ns3::AdhocWifiMac");
    WifiHelper wifi;wifi.SetStandard(WIFI_STANDARD_80211p);
    phy.Set("ChannelSettings",StringValue("{172, 10, BAND_5GHZ, 0}"));
    std::cerr<<"MAC=ad-hoc (not OCB)\n";
#endif
    wifi.SetRemoteStationManager("ns3::ConstantRateWifiManager",
        "DataMode",StringValue("OfdmRate6MbpsBW10MHz"),"ControlMode",StringValue("OfdmRate6MbpsBW10MHz"));
    auto devices=wifi.Install(phy,mac,nodes);
    std::cerr<<"wifi ready\n";
    InternetStackHelper internet;internet.Install(nodes);
    Ipv4AddressHelper ipv4;ipv4.SetBase("10.1.0.0","255.255.0.0");ipv4.Assign(devices);
    auto type=TypeId::LookupByName("ns3::UdpSocketFactory");
    auto sink=Socket::CreateSocket(nodes.Get(0),type);
    if(sink->Bind(InetSocketAddress(Ipv4Address::GetAny(),9000))!=0)throw std::runtime_error("sink bind");
    sink->SetRecvCallback(MakeCallback(&Receive));
    txLog.open(prefix+"-tx.csv");rxLog.open(prefix+"-rx.csv");
    if(!txLog||!rxLog)throw std::runtime_error("cannot open logs");
    txLog<<"tx,identity,nonce,stamp_us,kind,send_us,queued\n";
    rxLog<<"tx,identity,nonce,stamp_us,kind,arrival_us\n";
    std::vector<Ptr<Socket>> sockets;
    for(uint32_t i=1;i<=n;++i){
        auto sock=Socket::CreateSocket(nodes.Get(i),type);
        sock->SetAllowBroadcast(true);
        if(sock->Connect(InetSocketAddress(Ipv4Address("255.255.255.255"),9000))!=0)throw std::runtime_error("source connect");
        sockets.push_back(sock);
        bool bad=stress && ((i+seed)%5==0);
        double hz=bad?8.0:2.0;
        double offset=rng->GetValue(0,1.0/hz);
        uint32_t j=0;
        for(double t=1+offset;t<11;t+=1.0/hz){
            auto stamp=Seconds(t).GetMicroSeconds()+(bad?4900000:0);
            Simulator::Schedule(Seconds(t),&Send,sock,i,j,stamp,bad?std::string("stress"):std::string("honest"));
            if(j%5==0)Simulator::Schedule(Seconds(t+0.7),&Send,sock,i,j,stamp,std::string("repeat"));
            ++j;
        }
    }
    std::cerr<<"running\n";
    Simulator::Stop(Seconds(12));Simulator::Run();Simulator::Destroy();
    txLog.close();rxLog.close();
    std::cerr<<"finished\n";
}
