const fs=require("node:fs"),vm=require("node:vm"),assert=require("node:assert/strict");
const elements={};
const el=id=>elements[id]??={value:"",setAttribute(){},addEventListener(){},replaceChildren(){},append(){}};
const host="192.168.195.130", end="2026-12-25T07:15:00Z",target="2026-12-25T07:10:00Z";
const data={host,end,start:target,packets:4,global_runs:1,hosts:[],peers:{},protocols:{},bucket_minutes:5,buckets:[{start:target,packets:4,bytes:320,runs:1}],bytes:320};
let b={host,end,target,start:target,current:4,current_seconds:290.7,active:3,days:1,
       ready:false,min_active:20,min_days:3,min_seconds:240,history:2016,missing:1936,sufficient:65,quiet:62};
const context={window:{},document:{querySelector:el},$:el,element:()=>({style:{},setAttribute(){},append(){}}),
    request:async path=>path.startsWith("/api/history")?data:b,number:String,bytes:String,URLSearchParams};
vm.runInNewContext(fs.readFileSync(require.resolve("../dashboard/static/history.js"),"utf8"),context);
const chat=fs.readFileSync(require.resolve("../dashboard/static/noesis.js"),"utf8");
const answer=vm.runInNewContext(chat.slice(chat.indexOf("function answer("),chat.indexOf("const reducedMotion"))+"\nanswer",context);
const ask=q=>answer(q,{noesis:{}});
el("history").hidden=true;
assert.match(ask("What is my baseline?"),/Load an IP/);
el("history").hidden=false;
async function load(change){
    b={...b,...change};
    await el("hist-go").onclick();
    await new Promise(resolve=>setImmediate(resolve));
}
(async()=>{
    await load({});
    const replies=["what is my baseline","why is my baseline still learning","is there a packet spike"].map(ask);
    console.log(replies.join("\n"));
    assert.match(replies[0],/3 qualifying intervals across 1 UTC date\./);
    assert.match(replies[1],/17 more active intervals and activity on 2 additional UTC dates/);
    assert.match(replies[2],/4 stored packets.*96.9%.*enough active history/);
    await load({days:3,active:19});
    assert.match(ask("why is my baseline still learning"),/1 more active interval within/);
    await load({ready:true,limit:20,median:10,mad:0,current:100,current_seconds:60,active:30});
    assert.match(ask("packet spike"),/can't assess/);
    await load({current_seconds:300});
    assert.match(ask("traffic spike"),/exceeds the review threshold/);
    await load({current:20});
    assert.match(ask("packet spike"),/did not exceed/);
    await load({current:0});
    assert.match(ask("packet spike"),/no matching packets/);
    el("history").hidden=true;
    await load({days:1,active:3,ready:false,current:4,current_seconds:290.7});
    for(const q of ["What is my baseline?", "Why is my baseline still learning?", "Is there a packet spike?"]){
        const reply=ask(q);
        console.log(reply);
        assert.match(reply,/Last loaded Traffic history/);
        assert.match(reply,/192.168.195.130/);
    }
    assert.match(ask("Is there a packet spike?"),/96.9%/);
    delete context.window.aegisHistoryReply;
    assert.match(ask("Is there a packet spike?"),/Host baseline panel/);
    console.log("Baseline replies passed");
})().catch(e=>{console.error(e);process.exitCode=1});
