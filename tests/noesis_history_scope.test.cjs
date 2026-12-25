const vm=require("node:vm"), fs=require("node:fs"), assert=require("node:assert/strict");
const read=file=>fs.readFileSync(require.resolve("../dashboard/static/"+file),"utf8");
const chat=read("noesis.js");
const part=(a,b)=>chat.slice(chat.indexOf(a),chat.indexOf(b,chat.indexOf(a)));
function element(){return {value:"",style:{},append(){},replaceChildren(){},setAttribute(){},addEventListener(){}}}
const elements=new Map();
function $(id){if(!elements.has(id))elements.set(id,element());return elements.get(id)}
const peak={start:"2026-12-25T12:56:02Z",packets:74,bytes:7000,runs:2};
let report={host:"192.168.195.20",packets:88,bytes:8248,global_runs:28,peak,
 start:"2026-12-25T12:43:02Z",end:"2026-12-25T12:58:02Z",bucket_minutes:1,
 buckets:[peak],protocols:{ARP:8,ICMP:80},peers:{"192.168.195.130":88},hosts:[]};
const ctx=vm.createContext({window:{},document:{querySelector:$},$,element,URLSearchParams,
 number:n=>n.toLocaleString("en-US"),bytes:String,request:async p=>p.includes("baseline")?{}:report});
vm.runInContext(read("history.js"),ctx);
const answer=vm.runInContext(part("const fmt =","function item(")+part("function answer(","const reducedMotion")+"\nanswer",ctx);
const data={noesis:{state:"recent"},totals:{total_packets:712,total_bytes:65600,total_alerts:0},status_counts:{New:0}};
const ask=q=>answer(q,data), q="How many packets were recorded?";
(async()=>{
 assert.match(ask(q),/Load a history/);
 await $("hist-go").onclick();
 console.log(ask(q));
 assert.match(ask(q),/192\.168\.195\.20.*88 packets.*8,248 bytes.*80 ICMP.*8 ARP/);
 assert.match(ask("How many ICMP packets were recorded?"),/80 ICMP packets/);
 assert.match(ask("How many ARP packets?"),/8 ARP packets/);
 assert.match(ask("What was the peak traffic?"),/74 of 88/);
 assert.match(ask("Who was the top peer?"),/88 recorded packets.*192\.168\.195\.130/);
 assert.match(ask("What is ICMP?"),/Internet Control Message Protocol/);
 $("history").hidden=true;
 assert.match(ask(q),/712 stored packets/);
 $("history").hidden=false;
 report={...report,host:null,packets:0,bytes:0,protocols:{},peak:null};
 await $("hist-go").onclick();
 assert.match(ask(q),/all hosts.*0 packets/);
 console.log("History scope passed");
})().catch(e=>{console.error(e);process.exitCode=1});
