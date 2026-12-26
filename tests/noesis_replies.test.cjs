// Run with node tests/noesis_replies.test.cjs. No browser or packages required.
const fs=require("node:fs"),path=require("node:path"),vm=require("node:vm");
const assert=require("node:assert/strict");
const read=file=>fs.readFileSync(path.join(__dirname,"../dashboard/static",file),"utf8");
const chat=read("noesis.js"),ui=read("dashboard.js");
function part(src,start,end){
    const i=src.indexOf(start), j=src.indexOf(end,i);
    assert(i>=0 && j>i);
    return src.slice(i,j);
}
const answer=vm.runInNewContext([
    part(ui,"function explainFinding","function renderFinding"),
    part(chat,"const fmt =","function item("),
    part(chat,"function answer(","const reducedMotion"),
    "answer"
].join("\n"));
const d={
    totals:{total_packets:100,total_alerts:1,total_runs:1},
    latest_run:{summary:{total_hosts:2}},status_counts:{New:1},new_high:0,
    worker:{state:"unknown"},noesis:{state:"recent",title:"Recent monitoring data"},
    protocol_distribution:[{protocol:"TCP",packet_count:100}],
    priority_alert:{title:"High TCP SYN activity",host:"192.168.195.20",status:"New",
        severity:"Medium",rule_id:"HIGH_TCP_SYN_ACTIVITY",
        window_start:"2026-12-24T11:01:47Z",window_end:"2026-12-24T11:01:57Z",
        evidence:{syn_packets:100,syn_packets_per_second:10,minimum_packets:100,rate_threshold:10}}
};
assert.match(answer("Is my network under attack?",d,true),/simulation.*192\.168\.195\.20.*8080/i);
assert.match(answer("Is my network under attack?",d,false),/confirm or rule out.*Medium/i);
const checks=[
    ["what should i investigate first?",/192\.168\.195\.20.*destination services.*11:01:47/],
    ["are there any security threats",/1 new alert.*Medium.*test finding/],
    ["explain the alert",/100 initial TCP SYN packets over 10 seconds.*matched.*exactly/],
    ["summarise my network",/100 stored packets.*100%.*2 hosts/],
    ["is my network safe?",/synthetic packets.*8080/]
];
for(const demo of [true,false]){
    const replies=checks.map(([q,pattern])=>{
        const text=answer(q,d,demo);
        if(demo) assert.match(text,pattern);
        else assert.doesNotMatch(text,/simulation|8080|demo data/i);
        return text;
    });
    assert.equal(new Set(replies).size,5);
    if(demo)console.log(replies.join("\n"));
}
assert.match(answer("am I safe?",d),/can’t establish/);
d.noesis.state="stale";
assert.match(answer("explain this alert",d),/unconfirmed/);
d.priority_alert.evidence={};
assert.doesNotMatch(answer("explain the alert",d),/matched|NaN|undefined/);
d.priority_alert=null;d.status_counts.New=0;d.totals.total_alerts=0;
assert.match(answer("explain the alert",d),/no new alert/);
assert.match(answer("any threats?",d),/no stored alerts/);
assert.match(answer("what is bot health?",d),/can’t verify/);
assert.match(answer("most used protocol?",d),/TCP/);
assert.match(answer("is my network safe?",null),/unavailable/);
console.log("NOESIS reply checks passed");
