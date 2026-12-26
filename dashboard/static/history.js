(() => {
    "use strict";
    const el = id => $("hist-"+id);
    let version = 0, report = null;
    const stamp = t => t.slice(0,19).replace("T"," ");
    function link(ip,d) {
        const btn=element("button",ip);
        btn.onclick=()=>{
            el("host").value=ip;
            el("range").value=String(d.bucket_minutes*d.buckets.length);
            el("end").value=d.end;
            load();
        };
        return btn;
    }
    let measure="packets";
    function chart(d){
        el("title").textContent= (measure==="bytes"?"Traffic volume":"Packet activity")+" · "+d.bucket_minutes+" min intervals";
        el("bars").replaceChildren();
        const peak=d.buckets.reduce((x,y)=>x[measure]>=y[measure]?x:y);
        const scale=peak[measure]||1;
        const gaps=d.buckets.filter(b=>!b.runs).length;
        el("peak").textContent=(peak[measure]?"Peak · "+number(peak[measure])+" "+measure+" at "+stamp(peak.start)+" UTC":"No "+measure+" recorded")+
            " · "+gaps+" of "+d.buckets.length+" intervals without recorded runs";
        el("count").setAttribute("aria-pressed",String(measure==="packets"));
        el("volume").setAttribute("aria-pressed",String(measure==="bytes"));
        let selected;
        for(const b of d.buckets){
            const btn=element("button",null,"hist-bar"+(b[measure]?"":" empty")+(b.runs?"":" no-run"));
            const bar=element("span");
            bar.style.height=(100*b[measure]/scale)+"%";
            btn.append(bar);
            const text=stamp(b.start)+" UTC · "+number(b.packets)+" packets · "+bytes(b.bytes)+" · "+number(b.runs)+" global runs";
            btn.setAttribute("aria-label",text);
            btn.setAttribute("aria-pressed","false");
            btn.onfocus=btn.onclick=btn.onmouseenter=()=>{
                if(selected) selected.setAttribute("aria-pressed","false");
                selected=btn;
                selected.setAttribute("aria-pressed","true");
                const start=stamp(b.start);
                const time=d.start.slice(0,10)===d.end.slice(0,10)?start.slice(11,16):start.slice(5,16);
                el("hover").textContent=time+" UTC · "+number(b[measure])+" "+measure;
            };
            el("bars").append(btn);
            if(b.start===peak.start) btn.onclick();
        }
        el("axis").replaceChildren(element("span",stamp(d.start).slice(5,16)),element("span",stamp(d.end).slice(5,16)));
    }
    el("count").onclick=()=>{measure="packets"; if(report)chart(report);};
    el("volume").onclick=()=>{measure="bytes"; if(report)chart(report);};
    function render(d) {
        el("info").textContent=(d.host || "All packets")+" · "+stamp(d.start)+" to "+stamp(d.end)+" UTC · end excluded";
        el("metrics").replaceChildren();
        for (const [name,value,sub] of [
            ["Packets",number(d.packets),"Stored in this range"],
            ["Volume",bytes(d.bytes),number(d.bytes)+" bytes"],
            ["Peak packets",d.peak?number(d.peak.packets):"—",d.peak?stamp(d.peak.start)+" UTC":"No stored packets"],
            ["Detection runs",number(d.global_runs),"All hosts · recording time"]]) {
            const box=element("article",null,"metric glass");
            box.append(element("span",name),element("strong",value),element("small",sub));
            el("metrics").append(box);
        }
        chart(d);
        el("protos").textContent=Object.entries(d.protocols).sort((a,b)=>b[1]-a[1])
            .map(([p,n])=>p+" "+number(n)+" ("+(100*n/d.packets).toFixed(1)+"%)").join("   ·   ") || "No matching packets recorded.";
        el("rows").replaceChildren();
        for(const h of d.hosts){
            const row=element("tr"),cell=element("td");
            cell.append(link(h.ip,d)); row.append(cell);
            for(const value of [number(h.packets),number(h.sent),number(h.received),number(h.same_ip),bytes(h.bytes),stamp(h.last)])
                row.append(element("td",value));
            el("rows").append(row);
        }
        el("peers").replaceChildren();
        if(d.host){
            el("peers").textContent=Object.keys(d.peers).length?"Top peers  ":"No distinct peer IP recorded.";
            for(const [ip,n] of Object.entries(d.peers)){
                const button=link(ip,d); button.textContent+=" · "+number(n);
                el("peers").append(button);
            }
        }
        el("results").hidden=false;
    }
    let baseline = null;
    function summary(b){
        const readiness = b.ready ? "Experimental baseline" : "Learning";
        return b.host+" · "+readiness+" · "+b.active+" active intervals (minimum "+b.min_active+
            ") across "+b.days+" UTC date"+(b.days===1?"":"s")+" (minimum "+b.min_days+").";
    }
    function evaluation(b){
        return stamp(b.target)+" to "+b.end.slice(11,19)+" UTC"+
            (b.end.slice(0,10)!==b.target.slice(0,10)?" next day":"")+
            " · "+b.current+" stored packets · "+b.current_seconds.toFixed(1)+
            "/300 seconds analysed. "+b.state+".";
    }
    function threshold(b){
        return "Median "+b.median+" packets · Median absolute deviation "+b.mad+
            " · Review above "+b.limit+" packets per five minutes.";
    }
    async function loadBaseline(d,id){
        const status=el("readiness"), box=el("assessment");
        box.replaceChildren();
        status.textContent="Select an IP address to assess its stored traffic.";
        if(!d.host) return;
        status.textContent="Checking seven days of host activity…";
        try{
            const b=await request("/api/baseline?"+new URLSearchParams({host:d.host,end:d.end}));
            if(id!==version) return;
            status.textContent=summary(b);
            if(!b.ready){
                const progress=element("progress");
                progress.max=b.min_active;
                progress.value=Math.min(b.active,b.min_active);
                progress.setAttribute("aria-label","Active five-minute intervals toward baseline");
                status.append(progress,element("span",baselineReply(b,"remaining")));
            }
            const missing=b.history-b.sufficient-b.missing;
            const parts=[
                ["Last complete five minutes",evaluation(b)],
                ["Seven days of training · UTC",stamp(b.start)+" to "+stamp(b.target)+
                 " (end excluded). Uses the history end time regardless of chart range."],
                ["Analysis coverage",b.sufficient+" of "+b.history+" intervals had at least "+
                 b.min_seconds+" seconds analysed. "+b.quiet+" of those had no host packets. "+
                 b.missing+" had no analysis and "+missing+" had partial coverage below the minimum."]
            ];
            if(b.ready) parts.push(["Active intervals only",threshold(b)]);
            for(const [label,value] of parts){
                const part=element("div");
                part.append(element("strong",label),element("p",value));
                box.append(part);
            }
            box.append(element("p","Analysis windows estimate coverage. This read-only check creates no alerts."));
            baseline=b;
        }catch(error){
            if(id===version) status.textContent="Baseline unavailable. Reload history to retry.";
        }
    }
    async function load(){
        const id=++version;
        baseline=null;
        report=null;
        el("results").hidden=true;
        el("info").textContent="Loading stored traffic…";
        const params=new URLSearchParams({minutes:el("range").value});
        for(const field of ["host","end"]){
            const value=el(field).value.trim();
            if(value) params.set(field,value);
        }
        try{
            const data=await request("/api/history?"+params);
            if(id!==version) return;
            render(data);
            loadBaseline(data,id);
            report=data;
        }catch(err){
            if(id===version) el("info").textContent=err.message==="HTTP 400"?
                "Check the IP and use an end time with a timezone, such as 2026-12-24T15:12:34Z.":
                "History unavailable. Check the dashboard service and database.";
        }
    }
    document.querySelector('[data-view="history"]').addEventListener("click",()=>{if(!report) load();});
    el("go").onclick=load;
    el("download").onclick=()=>{
        if(!report) return;
        const params=new URLSearchParams({
            minutes:String(report.bucket_minutes*report.buckets.length),
            end:report.end
        });
        if(report.host) params.set("host",report.host);
        window.location.assign("/api/report?"+params);
    };
    el("reset").onclick=()=>{
        el("host").value=el("end").value="";
        el("range").value="1440";
        load();
    };
    for(const field of ["host","end"]) el(field).onkeydown=e=>{if(e.key==="Enter")load();};
    $("refresh").addEventListener("click",()=>{if(!$("history").hidden) load();});
    function units(n,word){
        return n+" "+word+(n===1?"":"s");
    }
    function baselineReply(b,q){
        if(/\bspikes?\b/.test(q)){
            const info=b.host+" had "+units(b.current,"stored packet")+" in the five minutes starting "+
                stamp(b.target)+" UTC. ";
            if(b.current_seconds<b.min_seconds)
                return info+"I can't assess a spike. Only "+Math.floor(b.current_seconds)+
                    " of 300 seconds were analysed. I need at least "+b.min_seconds+".";
            if(!b.current) return info+"There are no matching packets to compare.";
            if(!b.ready) return info+"Analysis covered "+(b.current_seconds/3).toFixed(1)+
                "% of the interval. There isn't enough active history to judge whether that count is unusual.";
            if(b.current>b.limit) return info+"That exceeds the review threshold of "+b.limit+
                ". Check the peers and protocols in Captured packets. A spike alone cannot confirm an attack.";
            return info+"The count did not exceed the review threshold of "+b.limit+".";
        }
        if(/\b(why|still learning|how long|how many|need|remaining)\b/.test(q)){
            if(b.ready) return b.host+" meets both history requirements. "+threshold(b);
            const needs=[];
            if(b.active<b.min_active) needs.push(units(b.min_active-b.active,"more active interval"));
            if(b.days<b.min_days) needs.push("activity on "+units(b.min_days-b.days,"additional UTC date"));
            return b.host+" still needs "+needs.join(" and ")+" within the rolling seven-day window. "+
                "Each five-minute interval needs at least one host packet and "+b.min_seconds+" seconds of analysis.";
        }
        const sample=units(b.active,"qualifying interval")+" across "+units(b.days,"UTC date");
        if(!b.ready) return "I'm still learning the usual packet count for "+b.host+
            ". The past seven days provided "+sample+".";
        return "For "+b.host+", the median is "+units(b.median,"packet")+
            " per active five-minute interval, based on "+sample+
            ". Counts above "+b.limit+" merit review.";
    }
    window.aegisHistoryReply = q => {
        if(/\b(baseline|(?:packet|traffic) spikes?|still learning)\b/.test(q)){
            if(!report?.host) return "Load an IP address in Traffic history first.";
            if(!baseline) return el("readiness").textContent;
            const context=$("history").hidden ?
                "Last loaded Traffic history (ending "+stamp(baseline.end)+" UTC). " : "";
            return context+baselineReply(baseline,q);
        }
        if($("history").hidden) return "";
        // Match simple totals only. Keep peak, alert and latest-run questions separate.
        const total=q.match(/^(?:how many|number of|count|total)(?: of)?(?: the)?(?: stored| recorded| captured)?(?: (icmp|arp|tcp|udp|icmpv6|ipv4|ipv6))? packets?(?: (?:were |are |have been )?(?:recorded|stored|captured))?(?: (?:in |for |on |during )?(?:the |this )?(?:selected range|displayed range|range|traffic history|time range|window|interval|selection|host|ip))?$/);
        if(total){
            if(!report) return "Load a history range first.";
            const d=report, proto=total[1]?.toUpperCase();
            const n=proto ? Object.entries(d.protocols).find(([key])=>key.toUpperCase()===proto)?.[1]??0 : d.packets;
            const label=proto ? proto+" " : "";
            const breakdown=Object.entries(d.protocols).sort((a,b)=>b[1]-a[1])
                .map(([key,value])=>number(value)+" "+key).join(", ");
            return "For "+(d.host||"all hosts")+" in the displayed range, AEGIS recorded "+
                number(n)+" "+label+(n===1?"packet":"packets")+
                (proto?"":" ("+number(d.bytes)+" bytes)")+"."+
                (!proto && breakdown?" Protocols include "+breakdown+".":"")+
                (n===0?" Capture gaps may exist.":"");
        }
        if(!/\b(peak|busiest|top peer|traffic history|selected range)\b/.test(q)) return "";
        if(!report) return "Load a history range first.";
        const d=report;
        if(/\b(bytes|volume|bandwidth)\b/.test(q) && !q.includes("top peer")){
            const peak=d.buckets.reduce((x,y)=>x.bytes>=y.bytes?x:y);
            return peak.bytes?"Largest stored volume for "+(d.host||"all traffic")+" was "+number(peak.bytes)+
                " bytes in the "+d.bucket_minutes+"-minute interval starting "+stamp(peak.start)+" UTC. This is a byte count, not an instantaneous rate.":"No bytes recorded for this selection.";
        }
        if(!d.peak) return "No matching packets were stored in this range. Capture gaps may exist.";
        const peer=Object.entries(d.peers)[0];
        if(q.includes("top peer")) return !d.host?"Select an IP in Traffic history first.":peer?
            d.host+" exchanged "+number(peer[1])+" recorded packets with "+peer[0]+" in this range.":"No distinct peer IP was recorded.";
        return "For "+(d.host||"all traffic")+" in the displayed range, the busiest "+d.bucket_minutes+
            "-minute interval started at "+stamp(d.peak.start)+" UTC with "+number(d.peak.packets)+" of "+number(d.packets)+" stored packets.";
    };
})();
