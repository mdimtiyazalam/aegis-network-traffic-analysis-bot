const fs=require("node:fs"),vm=require("node:vm"),assert=require("node:assert/strict");
const src=fs.readFileSync(require.resolve("../dashboard/static/noesis.js"),"utf8");
const part=(a,b)=>src.slice(src.indexOf(a),src.indexOf(b,src.indexOf(a)));
const answer=vm.runInNewContext(part("const fmt =","function item(")+part("function answer(","const reducedMotion")+"\nanswer");
const data={noesis:{state:"recent"},totals:{total_packets:400,total_alerts:0},status_counts:{New:0},
    protocol_distribution:[{protocol:"UDP",packet_count:400}],monitored_network:"192.168.195.0/24",
    recent_packets:[{timestamp:"2026-12-25T07:51:40Z",source_ip:"192.168.195.130",source_port:51000,
       destination_ip:"192.168.195.20",destination_port:5300,packet_size:96,protocol:"UDP"}]};
const cases=[
 ["What is DNS?",/Domain Name System.*UDP\/53, TCP\/53/],
 ["Which port does it use?",/For DNS/],
 ["what is UDP?",/User Datagram Protocol/],
 ["what port does UDP use",/no single fixed port/],
 ["what is TCP",/Transmission Control Protocol/],
 ["Which port does ARP use?",/no ports/],
 ["What port does ICMP use?",/types and codes/],
 ["TCP vs UDP",/retransmits.*datagrams/],
 ["why are all the packets UDP?",/spike lab/],
 ["Explain the latest packet",/Simulation.*51000.*96 bytes.*5300.*UDP/],
 ["how many UDP packets did I capture?",/400 of 400/],
 ["most used protocol?",/400 of 400/],
 ["Which port does HTTPS use?",/UDP\/443/],
 ["UDP 53",/DNS/],["TCP 22",/SSH/],["What is 443?",/HTTPS/],
 ["What is port 5300?",/heartbeat.*sample destination/],
 ["What is port 51000?",/dynamic/],["Port 0",/reserved/],["port 65536",/65535/],
 ["UDP 22",/no matching/],["is port 22 open?",/listening/],
 ["What is an IP address?",/network interface/],["what is my subnet?",/192.168.195.0/],
 ["Explain SYN ACK",/responder/],["What is protocol number 17?",/means UDP/],
 ["What is the difference between source and destination ports?",/sender.*receiver/],
 ["What is a packet?",/unit of network data/],["What is a three-way handshake?",/SYN-ACK/],
 ["Which port does DHCP use?",/UDP\/67, UDP\/68/],["protocol guide",/SSH TCP\/22/],
 ["packet topics",/ICMP/],["explain secure shell",/SSH/],["List common UDP ports",/DNS 53/],
 ["What is the difference between HTTP and HTTPS?",/HTTPS.*HTTP/],
 ["What is a MAC address?",/local link/],["What is IGMP?",/multicast/]
];
for(const [q,re] of cases){
 const result=answer(q,data,true);
 assert.match(result,re,q+" -> "+result);
}
assert.match(answer("what is arp",null),/Address Resolution/);
assert.match(answer("explain the latest packet",null),/don’t have/);
assert.match(answer("what is UDP",data,false),/datagrams/);
console.log(cases.length+3,"education checks passed");
const rows=JSON.parse(part("const entries = [","\n        ];").split("const entries = ")[1]+"]");
for(const [names] of rows){
 const name=names.split("|")[0],r=answer("What is "+name+"?",data,false);
 assert.ok(r.startsWith(name+" —"),name+" -> "+r);
}
console.log(rows.length,"topics");
assert.match(answer("192.168.195.130:51000 → 192.168.195.20:5300 UDP 96 bytes",null),/51000.*5300.*UDP.*96 bytes/);
assert.match(answer("what is port 8083?",null),/spike lab/);
for(const [names] of rows.slice(0,58)){
 const name=names.split("|")[0];
 const lesson=answer("Explain "+name+" and what it is used for",null);
 assert.ok(lesson.startsWith(name+" — "),name+" -> "+lesson);
 assert.ok(lesson.includes("Example — ")&&lesson.includes("In a capture — "),name);
 const example=answer("Give me an example",null);
 assert.ok(example.startsWith(name+" — ")&&example!==lesson,name);
 assert.ok(answer("What should I look for?",null).includes("selected metadata"),name);
 assert.ok(answer("What is it for?",null).startsWith(name+" — "),name);
}
assert.match(answer("Explain DNS protocol",null),/Domain Name System.*\n\nExample.*example.com/);
assert.match(answer("How does it work?",null),/browser/);
assert.match(answer("What port does it use?",null),/UDP\/53/);
assert.match(answer("What is dynamic host configuration protocol?",null),/DORA/);
assert.match(answer("Explain the latest packet",data,true),/51000/);
assert.match(answer("Explain this protocol",data,true),/UDP .*\n\nExample/);
assert.match(answer("How many UDP packets?",data,false),/400 of 400/);
console.log("58 detailed lessons and follow-ups passed");
const packet={source_ip:"192.168.195.1",source_port:137,destination_ip:"192.168.195.255",destination_port:137,
 protocol:"UDP",packet_size:92,timestamp:"2026-12-25T08:42:18.445614+00:00"};
const observed={...data,recent_packets:[packet]};
const response=answer("Explain the latest packet.",observed);
console.log(response);
assert.match(response,/08:42:18 UTC.*92 bytes/);
assert.match(response,/broadcast address for 192.168.195.0\/24/);
assert.match(response,/NetBIOS Name Service/);
assert.doesNotMatch(response,/DNS often/);
assert.match(answer("Explain this protocol.",data),/UDP — .*User Datagram Protocol[\s\S]*NBNS/);
assert.match(answer("What service is this?",data),/NBNS/);
assert.match(answer("Why broadcast?",data),/addressed the subnet/);
assert.match(answer("What should I check?",data),/udp.port == 137/);
for(const net of ["192.168.192.0/21","192.168.195.254/31","192.168.195.255/32",undefined])
    assert.doesNotMatch(answer("Explain the latest packet",{...observed,monitored_network:net}),/broadcast address/);
assert.doesNotMatch(answer("Explain the latest packet",{...observed,recent_packets:[{...packet,protocol:"ICMP"}]}),/port 137|NetBIOS/);
console.log("Packet context checks passed");
assert.match(answer("Explain the latest packet",{...observed,monitored_network:"192.168.192.0/22"}),/broadcast address/);
