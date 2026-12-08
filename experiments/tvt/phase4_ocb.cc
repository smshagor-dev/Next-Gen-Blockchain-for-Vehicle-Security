// Controlled 802.11p OCB broadcast trace generator; synthetic logical identity.
#include "ns3/core-module.h"
#include "ns3/network-module.h"
#include "ns3/mobility-module.h"
#include "ns3/wifi-module.h"
#include "ns3/wave-module.h"
#include <fstream>
#include <sstream>
#include <vector>
#include <string>
#include <iomanip>
#include <stdexcept>
using namespace ns3;
static std::ofstream txLog,rxLog;
static uint64_t serial=0;
static constexpr uint16_t protocol=0x88b5;
static void Send(Ptr<NetDevice> dev,uint32_t ident,uint32_t nonce,int64_t stamp,std::string kind){
    uint64_t id=++serial;
    auto now=Simulator::Now().GetMicroSeconds();
    std::ostringstream s;
    s<<id<<" "<<ident<<" "<<nonce<<" "<<stamp<<" "<<kind;
    std::string body=s.str();body.resize(300,' ');
    auto p=Create<Packet>(reinterpret_cast<const uint8_t*>(body.data()),body.size());
    bool ok=dev->Send(p,dev->GetBroadcast(),protocol);
    txLog<<id<<","<<ident<<","<<nonce<<","<<stamp<<","<<kind<<","<<now<<","<<ok<<"\n";
}
static bool Receive(Ptr<NetDevice> dev,Ptr<const Packet> p,uint16_t proto,const Address& src){
    if(dev->GetNode()->GetId()!=0 || proto!=protocol)return true;
    std::vector<uint8_t> b(p->GetSize());
    p->CopyData(b.data(),b.size());
    std::istringstream s(std::string(b.begin(),b.end()));
    uint64_t id;uint32_t ident,nonce;int64_t stamp;std::string kind;
    if(!(s>>id>>ident>>nonce>>stamp>>kind))throw std::runtime_error("invalid packet");
    rxLog<<id<<","<<ident<<","<<nonce<<","<<stamp<<","<<kind<<","<<Simulator::Now().GetMicroSeconds()<<"\n";
    return true;
}
int main(int argc,char**argv){
    uint32_t n=48,seed=1,stress=0;
    std::string prefix="trace";
    CommandLine cmd;
    cmd.AddValue("n","number of moving vehicles",n);
    cmd.AddValue("seed","replicate seed",seed);
    cmd.AddValue("stress","authenticated stress fixture",stress);
    cmd.AddValue("prefix","CSV output prefix",prefix);
    cmd.Parse(argc,argv);
    RngSeedManager::SetSeed(12345);RngSeedManager::SetRun(seed);
    NodeContainer nodes;nodes.Create(n+1);
    YansWifiPhyHelper phy;
    YansWifiChannelHelper channel;
    channel.SetPropagationDelay("ns3::ConstantSpeedPropagationDelayModel");
    channel.AddPropagationLoss("ns3::LogDistancePropagationLossModel",
       "Exponent",DoubleValue(2.7),"ReferenceLoss",DoubleValue(47.86));
    phy.SetChannel(channel.Create());
    phy.Set("TxPowerStart",DoubleValue(20));phy.Set("TxPowerEnd",DoubleValue(20));
    auto mac=NqosWaveMacHelper::Default();
    auto wifi=Wifi80211pHelper::Default();
    wifi.SetRemoteStationManager("ns3::ConstantRateWifiManager",
        "DataMode",StringValue("OfdmRate6MbpsBW10MHz"),"ControlMode",StringValue("OfdmRate6MbpsBW10MHz"));
    auto devices=wifi.Install(phy,mac,nodes);
    MobilityHelper mobility;mobility.SetMobilityModel("ns3::ConstantVelocityMobilityModel");mobility.Install(nodes);
    nodes.Get(0)->GetObject<ConstantVelocityMobilityModel>()->SetPosition(Vector(0,0,2));
    auto rng=CreateObject<UniformRandomVariable>();rng->SetStream(991);
    txLog.open(prefix+"-tx.csv");rxLog.open(prefix+"-rx.csv");
    if(!txLog||!rxLog)throw std::runtime_error("cannot open logs");
    txLog<<"tx,identity,nonce,stamp_us,kind,send_us,queued\n";
    rxLog<<"tx,identity,nonce,stamp_us,kind,arrival_us\n";
    for(uint32_t i=0;i<=n;++i)devices.Get(i)->SetReceiveCallback(MakeCallback(&Receive));
    for(uint32_t i=1;i<=n;++i){
        auto m=nodes.Get(i)->GetObject<ConstantVelocityMobilityModel>();
        double x=rng->GetValue(-350,150), y=(i%2?3.5:-3.5);
        m->SetPosition(Vector(x,y,1.5));
        m->SetVelocity(Vector(rng->GetValue(15,30),0,0));
        bool bad=stress && ((i+seed)%5==0);
        double hz=bad?8.0:2.0;
        double offset=rng->GetValue(0,1.0/hz);
        uint32_t j=0;
        for(double t=1+offset;t<11;t+=1.0/hz){
            auto stamp=Seconds(t).GetMicroSeconds()+(bad?4900000:0);
            Simulator::Schedule(Seconds(t),&Send,devices.Get(i),i,j,stamp,bad?std::string("stress"):std::string("honest"));
            if(j%5==0)Simulator::Schedule(Seconds(t+0.7),&Send,devices.Get(i),i,j,stamp,std::string("repeat"));
            ++j;
        }
    }
    Simulator::Stop(Seconds(12));Simulator::Run();Simulator::Destroy();
    txLog.close();rxLog.close();
}
