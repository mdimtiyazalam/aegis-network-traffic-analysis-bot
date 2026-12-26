(() => {
    "use strict";
    const byId = id => document.getElementById(id);
    const orb = byId("noesis"), brief = byId("brief");
    let danger = false, redraw = () => {};
    orb.dataset.state = "unknown";
    // Escape the sidebar's backdrop filter and positioning context.
    document.body.append(orb);
    orb.title = "NOESIS · Click to chat · Drag or use arrow keys to move · Home to reset";
    const key = "aegis.noesis.position.v1";
    let x = 1, y = 1, drag = null, moved = false;
    try {
        const saved = JSON.parse(localStorage.getItem(key));
        if (Array.isArray(saved) && saved.length === 2 &&
            saved.every(n => Number.isFinite(n) && n >= 0 && n <= 1)) [x,y] = saved;
    } catch {}
    function save() {
        try { localStorage.setItem(key, JSON.stringify([x,y])); } catch {}
    }
    function place(left,top) {
        const pad = 14;
        const w = Math.max(1,document.documentElement.clientWidth - orb.offsetWidth - 2*pad);
        const h = Math.max(1,document.documentElement.clientHeight - orb.offsetHeight - 2*pad);
        const clamp = n => Math.max(0,Math.min(1,n));
        if (left !== undefined) {
            x = clamp((left-pad)/w);
            y = clamp((top-pad)/h);
        }
        orb.style.left = Math.round(pad+x*w)+"px";
        orb.style.top = Math.round(pad+y*h)+"px";
        orb.dataset.side = x < .5 ? "left" : "right";
    }
    place();
    window.addEventListener("resize",()=>place());
    orb.onpointerdown = e => {
        if (drag || !e.isPrimary || e.button !== 0) return;
        moved = false;
        drag = {id:e.pointerId, px:e.clientX, py:e.clientY, left:orb.offsetLeft, top:orb.offsetTop};
        orb.setPointerCapture(e.pointerId);
    };
    orb.onpointermove = e => {
        if (!drag || drag.id !== e.pointerId) return;
        const dx = e.clientX-drag.px, dy = e.clientY-drag.py;
        if (!moved && Math.hypot(dx,dy)<6) return;
        moved = true;
        orb.dataset.moving = "yes";
        place(drag.left+dx,drag.top+dy);
    };
    orb.onpointerup = orb.onpointercancel = orb.onlostpointercapture = e => {
        if (!drag || drag.id !== e.pointerId) return;
        drag = null;
        delete orb.dataset.moving;
        if (moved) save();
    };
    orb.onclick = e => {
        if (!moved || e.detail === 0) expand();
        moved = false;
    };
    orb.onkeydown = e => {
        const step = e.shiftKey ? 48 : 12;
        const delta = {ArrowLeft:[-step,0], ArrowRight:[step,0],
            ArrowUp:[0,-step], ArrowDown:[0,step]}[e.key];
        if (e.key === "Home") { x = y = 1; place(); }
        else if (delta) place(orb.offsetLeft+delta[0],orb.offsetTop+delta[1]);
        else return;
        e.preventDefault();
        save();
    };

    const head = brief.querySelector(".dialog-head");
    const close = byId("dismiss");
    const heading = byId("brief-title");
    heading.textContent = "NOESIS";
    close.textContent = "×";
    close.setAttribute("aria-label","Close NOESIS chat");
    const body = document.createElement("div");
    body.className = "ns-body";
    const foot = document.createElement("div");
    foot.className = "ns-foot";
    const status = item(heading,"small","Connecting…");
    const clear = item(head,"button","New chat");
    clear.type = "button";
    head.append(close);
    body.setAttribute("role","log");
    body.setAttribute("aria-label","NOESIS conversation");
    body.tabIndex = 0;
    const field = item(foot,"div","");
    const input = item(field,"textarea","");
    input.rows = 1;
    input.maxLength = 480;
    input.placeholder = "Message NOESIS…";
    input.setAttribute("aria-label","Message NOESIS");
    const send = item(field,"button","↑");
    send.type = "button";
    send.setAttribute("aria-label","Send message");
    const hint = item(foot,"small","Local replies · Ask about your network");
    brief.replaceChildren(head,body,foot);
    let snapshot = null, finish = null;

    function bubble(who,text) {
        const line = item(body,"div","");
        line.className = "ns-"+who;
        line.setAttribute("aria-label", who==="me"?"You":"NOESIS");
        return item(line,"p",text);
    }
    function fit() {
        input.style.height="auto";
        input.style.height=Math.min(104,input.scrollHeight)+"px";
        send.disabled = !finish && !input.value.trim();
    }
    function restart() {
        lesson.last=null;
        lesson.packet=null;
        if (finish) finish();
        body.replaceChildren();
        input.value = "";
        bubble("bot","Hi, I’m NOESIS. What would you like to know about your network?");
        const suggestions=item(body,"div","");
        suggestions.className="ns-prompts";
        for(const q of ["Is monitoring active?","What should I investigate first?","Summarise my network","TCP vs UDP","Explain the latest packet","Protocol guide"]) {
            const button=item(suggestions,"button",q);
            button.type="button";
            button.onclick=()=>submit(q);
        }
        fit();
    }
    clear.onclick=()=>{restart();input.focus();};
    function submit(raw) {
        const text=raw.trim();
        if(!text || finish) return;
        const suggestions=body.querySelector(".ns-prompts");
        if(suggestions) suggestions.remove();
        const demo = document.querySelector(".identity small")?.textContent?.trim()==="SYNTHETIC DEMO";
        const reply=answer(text,snapshot,demo);
        const time=snapshot?.generated_at;
        bubble("me",text);
        input.value="";
        const line=bubble("bot","•••");
        line.dataset.typing="yes";
        body.setAttribute("aria-busy","true");
        let timer, index=0;
        const words=reply.match(/\S+\s*/g)||[];
        const atEnd=()=>body.scrollHeight-body.scrollTop-body.clientHeight<54;
        const follow=()=>{body.scrollTop=body.scrollHeight;};
        finish=()=>{
            clearTimeout(timer);
            const stick=atEnd();
            line.textContent=reply;
            if(reply.includes("\n\n")){
                line.replaceChildren();
                reply.split("\n\n").forEach((part,i)=>{
                    if(i) line.append(document.createElement("br"),document.createElement("br"));
                    const idx=part.indexOf(" — ");
                    if(idx>0 && idx<32){
                        const title=document.createElement("strong");
                        title.textContent=part.slice(0,idx);
                        line.append(title,document.createTextNode(part.slice(idx)));
                    }else line.append(document.createTextNode(part));
                });
            }
            delete line.dataset.typing;
            if(time && !reply.includes("\n\n")) line.title="Dashboard snapshot · "+utc(time);
            finish=null;
            send.textContent="↑";
            send.setAttribute("aria-label","Send message");
            hint.textContent="Local replies · Enter to send";
            fit();
            body.setAttribute("aria-busy","false");
            if(stick) {
                follow();
                if(reply.includes("\n\n")){
                    const offset=line.parentElement.getBoundingClientRect().top-body.getBoundingClientRect().top;
                    if(offset<0) body.scrollTop+=offset-10;
                }
            }
        };
        function tick(){
            const stick=atEnd();
            line.textContent=index===0 ? words[index] : line.textContent+words[index];
            if(stick) follow();
            if(++index>=words.length) finish();
            else timer=setTimeout(tick,/[.!?]\s*$/.test(words[index-1])?145:52);
        }
        send.textContent="»";
        send.setAttribute("aria-label","Show full reply now");
        hint.textContent="NOESIS is typing…  ·  » shows the full reply";
        fit();
        input.focus({preventScroll:true});
        follow();
        if(reducedMotion.matches || reply.includes("\n\n")) finish();
        else timer=setTimeout(tick,300);
    }
    input.oninput=fit;
    input.onkeydown=e=>{
        if(e.key==="Enter" && !e.shiftKey && !e.isComposing) {
            e.preventDefault();
            if(!e.repeat) submit(input.value);
        }
    };
    send.onclick=()=>{if(finish) finish(); else submit(input.value);};
    restart();
    function answer(question, data, demo=false) {
        if (/^(hi|hello|hey|hey noesis|hi noesis)[!.? ]*$/i.test(question)) return "Hi! Ask me about traffic, ports or alerts. Try “What is ARP?”";
        if (/^(thanks|thank you)[!.? ]*$/i.test(question)) return "You’re welcome!";
        if(typeof lesson==="function"){
            const education=lesson(question,data,demo);
            if(education) return education;
        }
        if (!data?.noesis) return "Dashboard data unavailable. Check the connection and refresh.";
        const q = question.toLowerCase().replace(/[^a-z0-9]+/g," ").trim();
        const historyReply = typeof window!=="undefined" && window.aegisHistoryReply?.(q);
        if(historyReply) return (demo?"Demo data — ":"")+historyReply;
        if(/\b(baseline|(?:packet|traffic) spikes?|still learning)\b/.test(q)){
            return "Open Traffic history, enter a host IP and select Load history. If the Host baseline panel is missing, refresh the dashboard and check that the latest history script is installed.";
        }
        const t = data.totals, r = data.latest_run, info = data.noesis;
        const caution = info.state === "recent" ? "" : " "+info.title+". Current activity is unconfirmed.";
        const count = (n, label) => fmt(n)+" "+label+(n===1?"":"s");
        const fresh = data.status_counts.New;
        const alerts = !t.total_alerts ? "There are no stored alerts." :
            count(t.total_alerts,"stored alert")+" ("+fmt(fresh)+" new, "+fmt(data.new_high)+" new high-severity).";
        const a = data.priority_alert;
        const focus = a && a.status==="New" && typeof explainFinding==="function" ? explainFinding(a) : null;
        const label = focus ? "“"+a.title+"” on "+a.host+" ("+a.severity+" severity)" : "";
        const scope = demo ? "In this simulation, " : "";
        const w=data.worker;
        if (/\b(heartbeat|worker|bot health|monitoring|monitored|running|active|live|pid|cycles)\b/.test(q) &&
            !/\b(why|stale|outdated|amber|alerts?|protocols?|threats?|safe|secure|attacks?)\b/.test(q)) {
            if(demo && (!w || w.state==="unknown")) return "This simulation uses synthetic records. Check the live dashboard for the monitor heartbeat.";
            if(!w || w.state==="unknown") return "I can’t verify the continuous bot. Check the terminal and heartbeat file. "+info.title+".";
            const states={
                running:"The continuous bot is running.",
                degraded:"The bot is retrying after "+w.failures+" consecutive failures. Check network_bot.log.",
                stopped:"The continuous bot stopped.",
                failed:"The continuous bot exited with an error. Check network_bot.log.",
                unresponsive:"The heartbeat is overdue or the worker lock was released. Check the process and logs."
            };
            const progress=" Last reported phase: "+w.phase+" ("+w.age_seconds+" s ago). PID "+w.pid+" · "+w.completed+" completed cycles.";
            const packets=w.last_packets===0 ? " The last completed cycle stored no matching packets." :
                Number.isInteger(w.last_packets) ? " Last cycle: "+w.last_packets+" stored packets." : "";
            return states[w.state]+progress+packets+(info.state==="recent"?"":" "+info.title+".");
        }
        const help = "Ask about a stored alert, monitoring or a protocol. Try “What is UDP?”, “What uses port 53?” or “Explain the latest packet”.";
        if (/\b(yesterday|today|tomorrow|yesterday s|last \d+|past \d+|last week|last hour|last month|since|between)\b/.test(q))
            return "I can’t filter by that time range. Try the latest detection run or totals for all stored records.";
        if (/\b(interface|subnet|network address)\b/.test(q)) return "AEGIS is configured for "+data.monitored_network+" on "+data.capture_interface+"."+caution;
        if (/\b(why|meaning|mean)\b/.test(q) && /\b(amber|stale|outdated|yellow)\b/.test(q))
            return "The amber dot means I can’t confirm recent monitoring. I check packet time, detection time and the end of the analysis window. The default freshness limit is 15 minutes. "+info.title+".";
        if (/\b(safe|secure|compromised|hacked|in danger)\b/.test(q)) {
            if (demo) return "This demo uses synthetic packets. It can’t tell us whether your live network is safe. Check the live dashboard on port 8080 for current findings and monitoring health.";
            const issue = focus ? "The first new finding to check is "+label+". It doesn’t establish a compromise." :
                alerts+" A lack of new alerts doesn’t rule out suspicious activity.";
            return "I can’t establish network safety from the stored traffic alone. "+issue+
                (w?.state==="running" ? "" : " I can’t confirm that monitoring is running.")+caution;
        }
        if (/\b(explain|evidence|why was it flagged|why did|what triggered|what does|what caused)\b/.test(q) &&
            /\b(alerts?|finding|flagged|triggered|syn|evidence|it|this|that)\b/.test(q)) {
            if (!focus) return fresh ? "The alert details are unavailable. Open Security alerts and select Inspect." :
                "There’s no new alert to explain. You can inspect earlier findings under Security alerts.";
            const e = a.evidence || {};
            if (a.rule_id==="HOST_PACKET_SPIKE") {
                return (demo?"Simulation. ":"")+label+". "+focus.observation+
                    " A higher count alone cannot establish an attack. "+focus.advice;
            }
            if (a.rule_id==="HIGH_TCP_SYN_ACTIVITY") {
                const values=[e.syn_packets,e.syn_packets_per_second,e.minimum_packets,e.rate_threshold];
                let reason = "Some measurements or limits are missing. Check the original evidence.";
                if (values.every(Number.isFinite)) {
                    const exact=e.syn_packets===e.minimum_packets && e.syn_packets_per_second===e.rate_threshold;
                    reason = exact ? "Both values matched the rule’s minimums exactly, which is enough to trigger the alert." :
                        "The rule requires at least "+fmt(e.minimum_packets)+" initial SYN packets and an average of at least "+fmt(e.rate_threshold)+" per second.";
                }
                return "A SYN packet starts a TCP connection attempt. "+focus.observation+" "+reason+
                    " The count alone doesn’t show how many connections succeeded."+caution;
            }
            const limits=focus.metrics.filter(row=>row[2]!=="—").map(row=>row[0]+" ≥ "+row[2]);
            return label+". "+focus.observation+(limits.length?" Rule thresholds — "+limits.join(", ")+".":"")+caution;
        }
        if (/\b(investigate|recommend|recommendations|first|next steps|what should|what to do)\b/.test(q)) {
            if (focus) return "Start with "+label+". "+focus.advice+
                (a.window_start && a.window_end ? " Check the window from "+utc(a.window_start)+" to "+utc(a.window_end)+"." : "")+caution;
            const actions = [];
            if (data.new_high) actions.push("Review new high-severity alerts and their evidence first.");
            if (info.state !== "recent") actions.push("Check the capture process on "+data.capture_interface+" and the last detection logs. Verify that packet and analysis times advance.");
            if (data.status_counts.New > data.new_high) actions.push("Review the remaining new alerts for affected hosts and timestamps.");
            return actions.join(" ") || "No new alerts on record. Review the latest detection window and compare traffic with expected activity.";
        }
        if (/\b(under (?:an? )?attack|being attacked|am i attacked)\b/.test(q)) {
            if (demo) return "This simulation cannot tell whether your live network is under attack. "+
                (focus ? "The demo finding is "+label+". " : "")+
                "Check the live dashboard on port 8080 for current findings.";
            return "I can’t confirm or rule out an attack from these records alone. "+
                (focus ? "Review "+label+". "+(focus.advice || "Open Security alerts to inspect the evidence.") :
                 alerts+" Check monitoring coverage and recent traffic.")+caution;
        }
        if (/\b(threats?|suspicious|attacks?|breach)\b/.test(q)) {
            if (!focus) return alerts+" These records alone can’t rule out threats."+caution;
            return scope+(demo?"there ":"There ")+(fresh===1?"is ":"are ")+count(fresh,"new alert")+
                ". "+(fresh===1?"The finding is ":"The highest-priority new finding is ")+label+
                ". "+(demo?"This test finding applies only to the demo.":"The evidence warrants review but does not confirm an attack.")+caution;
        }
        if (/\b(protocols?|icmp|arp|tcp|udp|dns)\b/.test(q)) {
            const rows=data.protocol_distribution;
            if (!rows.length || !t.total_packets) return "No protocol data is stored yet.";
            const requested=q.match(/\b(icmp|arp|tcp|udp|dns)\b/);
            const row=requested ? rows.find(p=>p.protocol.toLowerCase()===requested[0]) :
                rows.reduce((a,b)=>a.packet_count>=b.packet_count?a:b);
            if (!row) return "No separate "+requested[0].toUpperCase()+" entry appears in the stored protocol breakdown.";
            return row.protocol+" accounts for "+fmt(row.packet_count)+" of "+fmt(t.total_packets)+
                " stored packets ("+(row.packet_count/t.total_packets*100).toFixed(1)+"%)."+caution;
        }
        if (/\b(last|latest|recent|when)\b/.test(q) && /\b(packets?|capture|captured)\b/.test(q) && !/\brun\b/.test(q))
            return (t.last_packet_at ? "Last recorded packet: "+utc(t.last_packet_at)+"." : "No packet timestamp is available.")+caution;
        if (/\b(last run|latest run|detection run|last analysis|latest analysis|last scan)\b/.test(q))
            return r ? "Latest run: "+utc(r.recorded_at)+". "+fmt(r.analyzed_packets)+" packets analysed, "+fmt(r.total_alerts)+" alerts."+caution : "No completed detection run is recorded.";
        if (/\b(alerts?|suspicious|threats?|attacks?|safe|secure|breach)\b/.test(q))
            return alerts+" "+(focus?"First in the review queue — "+label+". ":"")+(t.total_alerts ? "Open Security alerts for individual findings and evidence." : "Zero alerts cannot establish that the network is safe.")+caution;
        if (/\b(monitoring|monitored|live|outdated|stale|fresh|running|active|offline|online|amber)\b/.test(q))
            return info.state==="recent" ? "I see recent capture and analysis records. That alone can’t confirm the process is still running." :
                "I can’t confirm live monitoring. "+info.message.split(" Current activity")[0]+" Check whether the capture process on "+data.capture_interface+" is running.";
        if (/\b(summary|overview|summarize|summarise|status)\b/.test(q))
        {
            const top=(data.protocol_distribution || []).reduce((best,x)=>!best||x.packet_count>best.packet_count?x:best,null);
            const share=top && t.total_packets ? " "+top.protocol+" accounts for "+fmt(Math.round(1000*top.packet_count/t.total_packets)/10)+"% of stored packets." : "";
            const hosts=r?.summary?.total_hosts;
            const latest=Number.isInteger(hosts)?" The latest run saw "+count(hosts,"host")+".":"";
            return (demo?"Demo data — ":"")+count(t.total_packets,"stored packet")+" across "+count(t.total_runs,"detection run")+"."+share+latest+
                " "+(focus && fresh===1 ? "One new finding — "+label+"." : alerts)+caution;
        }
        if (/\b(packets|volume|bytes)\b/.test(q))
            return fmt(t.total_packets)+" stored packets, "+volume(t.total_bytes)+" in total."+caution;
        return help;
    }
    function protocolDetail(name){
        const topics={
            "TCP": [
                "When you download a file, the sender numbers the bytes. If a piece goes missing, TCP can resend it so your app receives the file in order.",
                "Look for SYN, SYN-ACK and ACK when a connection opens. Repeated SYNs may be retries."
            ],
            "UDP": [
                "During a voice call, late audio can be less useful than the next sound. An app can send each small piece immediately and decide for itself how to handle loss.",
                "Compare the two endpoints, ports, sizes and timing. UDP alone cannot identify a voice call."
            ],
            "ICMP": [
                "When you ping a router, your device sends an Echo Request. A reachable router may answer with an Echo Reply.",
                "For IPv4, type 8 is a request and type 0 is a reply. A missing reply can also mean filtering."
            ],
            "ICMPv6": [
                "An IPv6 host can ask which neighbour owns a local address before sending it a frame.",
                "Types 135 and 136 are neighbour solicitation and advertisement. Echo requests use 128."
            ],
            "ARP": [
                "To reach a website outside your subnet, your laptop usually needs the gateway’s MAC address. It broadcasts a question about the gateway’s IPv4 address and caches the reply.",
                "Compare the IP and MAC in replies. A changed mapping can also follow a router replacement."
            ],
            "NDP": [
                "An IPv6 laptop sends a Neighbour Solicitation and a neighbour can respond with a Neighbour Advertisement.",
                "Look for ICMPv6 types 135 and 136 on the local link."
            ],
            "IGMP": [
                "When a viewer joins a multicast TV channel, the receiver can report its group membership to the local router.",
                "Compare the group address with the multicast stream the host requested."
            ],
            "IP": [
                "A packet for another network goes to a router, which chooses the next hop using its routing table.",
                "Check source and destination addresses before looking at the transport protocol."
            ],
            "IPv4": [
                "A laptop can send a packet from 192.168.195.130 to 192.168.195.20. The subnet mask helps it decide whether to use a router.",
                "Check both addresses and the protocol field. Protocol 6 means TCP and 17 means UDP."
            ],
            "IPv6": [
                "An IPv6 client can use a DNS AAAA record to find a website’s IPv6 address and send packets there.",
                "Check the source, destination, Hop Limit and Next Header chain."
            ],
            "Ethernet": [
                "To send a packet on a wired LAN, the sender places it inside a frame addressed to the next device on that link.",
                "Compare the MAC addresses with the IP addresses. They describe different parts of delivery."
            ],
            "GRE": [
                "Two routers can carry an inner packet across another network by adding a GRE header and an outer IP header.",
                "The outer IP addresses identify tunnel endpoints. Inner addresses can be different."
            ],
            "ESP": [
                "A VPN gateway can wrap a packet in ESP to protect it between two sites.",
                "You may see only the tunnel endpoints and encrypted content."
            ],
            "AH": [
                "An IPsec peer can verify an authentication tag before accepting a packet. AH by itself leaves the content readable.",
                "Look for IP protocol 51 and the security association identifier."
            ],
            "OSPF": [
                "After a link failure, routers share the change and recalculate paths to other networks.",
                "Look for Hello messages between routers and changes in link-state advertisements."
            ],
            "SCTP": [
                "A signalling application can use separate streams so a missing message on one stream need not delay delivery on another.",
                "Look for INIT and INIT ACK during association setup."
            ],
            "DNS": [
                "When you type example.com, your device asks a resolver for an address. The resolver can reply from cache or look it up. Your browser then connects to the returned address.",
                "In ordinary DNS, match a query to its reply. A records give IPv4 addresses and AAAA records give IPv6 addresses."
            ],
            "DoH": [
                "A browser sends a DNS question inside an HTTPS request to its resolver.",
                "Port 443 is shared with web traffic. Encrypted packet metadata alone usually cannot reveal the queried name."
            ],
            "DoT": [
                "Your device opens a TLS connection to a resolver and sends DNS questions inside it.",
                "Look for the resolver endpoint on TCP 853. Encrypted questions may be hidden."
            ],
            "mDNS": [
                "A laptop looking for printer.local sends a multicast question. The printer can reply with its address.",
                "Check for UDP 5353 and the IPv4 multicast destination 224.0.0.251."
            ],
            "DHCP": [
                "When you join Wi-Fi, your device can Discover a server, receive an Offer, Request the address and get an Acknowledgement. This is called DORA.",
                "For a new lease, look for messages between UDP 68 and 67. A renewal may skip the first two steps."
            ],
            "DHCPv6": [
                "A client can send Solicit, receive Advertise, send Request and receive Reply to obtain a lease.",
                "Check for client port 546 and server or relay port 547."
            ],
            "HTTP": [
                "Your browser sends a GET request for a page. The server might reply with 200 OK and the page contents.",
                "In plain HTTP, a full capture may show the request path and response code."
            ],
            "HTTPS": [
                "On a shopping site, the browser checks the server certificate during TLS setup and exchanges protected web requests.",
                "Check the endpoint and transport. A port alone cannot tell you the page visited or prove the site is trustworthy."
            ],
            "QUIC": [
                "A browser can load several HTTP/3 resources in separate streams over one QUIC connection. Loss on one stream need not hold up the others.",
                "UDP 443 is a clue. Confirm the protocol with a QUIC-aware decoder."
            ],
            "TLS": [
                "When you sign in to a website, a handshake establishes shared keys before the browser sends protected data.",
                "Look for ClientHello and ServerHello in a full TLS capture. The application data is normally encrypted."
            ],
            "SSH": [
                "When VS Code connects to Ubuntu, SSH verifies the server identity, authenticates the user and carries terminal traffic in an encrypted channel.",
                "Check the server address and connection time. Your management SSH filter may exclude this traffic."
            ],
            "SFTP": [
                "An editor can copy a file to a remote server over an authenticated SSH channel.",
                "A TCP 22 connection could carry shell or file activity. Server logs help distinguish them."
            ],
            "FTP": [
                "A client sends a command on its control connection, then opens a separate data connection to download a file.",
                "The file transfer may use a different pair of ports from the command session."
            ],
            "FTPS": [
                "A client can request TLS on the FTP control connection before sending credentials.",
                "Check the control and data connections separately."
            ],
            "TFTP": [
                "A device starting over the network can request a boot file, then acknowledge numbered blocks.",
                "The opening request uses 69. Later packets normally use different ports."
            ],
            "Telnet": [
                "A terminal sends typed characters to a remote device and displays its responses.",
                "Ordinary Telnet can expose text. Avoid entering sensitive information over plain Telnet."
            ],
            "SMTP": [
                "A mail app submits a message to a mail server. That server can relay it to the recipient’s server.",
                "Check whether the endpoints are a client and server or two mail servers."
            ],
            "IMAP": [
                "Marking an email as read on your phone can update the mailbox so your laptop sees the same change.",
                "Look for connections to the mailbox server. Content is protected when TLS is used."
            ],
            "POP3": [
                "A mail application can retrieve a message from the server and keep a local copy.",
                "Compare the mail server address with the configured account."
            ],
            "NTP": [
                "Your Ubuntu server exchanges timestamps with a time source to estimate clock offset.",
                "Look for periodic requests and replies. Clock errors can make unrelated log events appear connected."
            ],
            "SNMP": [
                "A monitoring server asks a switch for interface counters. The switch can also send an unsolicited notification when a link fails.",
                "Distinguish polling on 161 from notifications on 162."
            ],
            "Syslog": [
                "A router can send a login event to a central log collector for later investigation.",
                "Check the sender, collector and event time. Encrypted transport hides message contents."
            ],
            "SMB": [
                "Opening a shared folder can cause your computer to authenticate, connect to the share and request file data.",
                "Look for the file server and client. A connection alone does not establish which file was read."
            ],
            "NetBIOS": [
                "A legacy Windows client can resolve a computer name before starting a file-sharing session.",
                "Distinguish name queries on port 137 from sessions on 139."
            ],
            "RDP": [
                "A remote client sends keyboard and mouse input and receives display updates from another computer.",
                "Compare the client and server with authorised remote access records."
            ],
            "LDAP": [
                "A directory client can search for a user’s group memberships before an application grants access.",
                "Check which directory server received the query and whether the session used TLS."
            ],
            "LDAPS": [
                "An application first establishes TLS to a directory server, then sends its directory request.",
                "The transport endpoint can be visible while query details remain encrypted."
            ],
            "Kerberos": [
                "After signing in, a user can obtain a service ticket and present it to a file server without sending the password to that server.",
                "Compare ticket requests with the authentication server and expected service."
            ],
            "BGP": [
                "One provider can announce reachable address prefixes to another provider and withdraw them when routes change.",
                "Look for a session between known routing peers."
            ],
            "RIP": [
                "Routers periodically advertise routes and their hop counts to neighbours.",
                "Check that the senders are expected routers."
            ],
            "IKE": [
                "Two VPN gateways agree on authentication and encryption settings before carrying protected traffic.",
                "Check for exchanges on UDP 500 and possible movement to 4500."
            ],
            "SIP": [
                "When you place a call, an INVITE asks the other endpoint to start a session. Media can travel separately.",
                "Separate call signalling from the audio or video stream."
            ],
            "RTP": [
                "A voice app numbers and timestamps audio packets so the receiver can play them in order.",
                "Sequence gaps may reflect loss or missing capture data."
            ],
            "MQTT": [
                "A temperature sensor publishes a reading to a broker. The broker forwards it to subscribers of that topic.",
                "Identify the broker and the publishing devices. TLS can hide the topic."
            ],
            "MySQL": [
                "A web app requests a record from a database server and receives the result.",
                "Look for the app server and database endpoint. The port alone cannot reveal the query."
            ],
            "PostgreSQL": [
                "A reporting app connects to a database, authenticates and requests rows.",
                "Compare the client address with expected application servers."
            ],
            "Redis": [
                "A web server can request a cached value by key to avoid repeating a database query.",
                "Check which clients are talking to the cache server."
            ],
            "VNC": [
                "A viewer receives screen updates and sends input back to a remote computer.",
                "Compare the viewer and server with expected remote sessions."
            ],
            "NFS": [
                "A Linux client mounts a remote directory and requests file data as applications read it.",
                "Check the file server and requesting client."
            ],
            "RADIUS": [
                "A Wi-Fi access point can ask an authentication server whether a user may join the network.",
                "Look for access requests and accept or reject responses."
            ],
            "Alternate HTTP": [
                "Opening the local AEGIS dashboard sends a web request to a listening server on port 8080.",
                "A loopback request may be absent from a capture on ens37."
            ],
            "HA cluster heartbeat": [
                "Cluster members can exchange small periodic messages to check whether a peer is reachable.",
                "Our spike lab uses 5300 as an example. Identical ports alone cannot establish the application."
            ]
        };
        return topics[name];
    }
    // Local reference, common deployments only. Sources: IANA port and protocol
    // registries, RFC 9293, 768, 1035, 7766, 9000 and 9114. No network requests.
    function lesson(question,data,demo=false) {
        const raw=question.toLowerCase().trim();
        const q=raw.replace(/[^a-z0-9]+/g," ").trim()
            .replace(/\b(protocl|protcol|protocoll)\b/g,"protocol")
            .replace(/\bwhat s\b/g,"what is")
            .replace(/\b(?:domain name system|dynamic host configuration protocol|transmission control protocol|user datagram protocol|address resolution protocol|internet control message protocol)\b/g,
                name=>({"domain name system":"dns","dynamic host configuration protocol":"dhcp","transmission control protocol":"tcp","user datagram protocol":"udp","address resolution protocol":"arp","internet control message protocol":"icmp"})[name]);
        const previous=lesson.last;
        lesson.last=null;
        const entries = [
            ["TCP|transmission control protocol","","Transmission Control Protocol provides an ordered, reliable stream of bytes. It uses acknowledgements and retransmits missing data. It has source and destination ports but no single fixed port. SSH commonly uses TCP 22 and HTTPS commonly uses TCP 443."],
            ["UDP|user datagram protocol","","User Datagram Protocol sends separate messages called datagrams without a connection handshake. Delivery and ordering are left to the application. UDP has source and destination ports but no single fixed port. DNS often uses UDP 53."],
            ["ICMP|ping","","Internet Control Message Protocol carries IP error reports and diagnostics. Ping uses echo requests and replies. ICMP uses types and codes instead of ports. Its IPv4 protocol number is 1."],
            ["ICMPv6|icmp v6","","ICMP for IPv6 carries diagnostics and supports neighbour discovery. Its next-header number is 58. It has no TCP or UDP ports."],
            ["ARP|address resolution protocol","","Address Resolution Protocol finds the local hardware address for an IPv4 next hop. A host asks who owns an address so it can send an Ethernet frame. ARP uses no ports."],
            ["NDP|neighbor discovery|neighbour discovery","","IPv6 Neighbour Discovery uses ICMPv6 to find nearby devices, their link-layer addresses and routers. It uses no ports."],
            ["IGMP","","Internet Group Management Protocol lets IPv4 devices report multicast group membership to routers. It uses IP protocol number 2 and no ports."],
            ["IP|internet protocol","","Internet Protocol delivers packets between network addresses. IP addresses identify endpoints and a transport protocol such as TCP or UDP can provide ports. IP itself has no ports."],
            ["IPv4|ip v4","","IPv4 uses 32-bit addresses such as 192.168.195.130. Routers forward packets using the destination address. IPv4 itself has no ports."],
            ["IPv6|ip v6","","IPv6 uses 128-bit addresses such as 2001:db8::1. Its Next Header field describes what follows. IPv6 itself has no ports."],
            ["Ethernet","","Ethernet moves frames across a local link using MAC addresses. A frame can carry an IP packet or an ARP message. Ethernet itself has no ports."],
            ["GRE","","Generic Routing Encapsulation carries one network packet inside another. It uses IP protocol 47, with no TCP or UDP port of its own."],
            ["ESP","","Encapsulating Security Payload protects IPsec traffic. Native ESP uses IP protocol 50 and no ports. NAT traversal can wrap it in UDP 4500."],
            ["AH","","Authentication Header provides integrity and authentication for IPsec. Native AH uses IP protocol 51 and has no ports."],
            ["OSPF","","Open Shortest Path First lets routers share network topology inside a routing domain. It uses IP protocol 89 and no TCP or UDP ports."],
            ["SCTP","","Stream Control Transmission Protocol sends reliable messages and can carry several streams in one association. It has its own ports and uses IP protocol 132."],
            ["DNS|domain name system","UDP/53 TCP/53","The Domain Name System looks up records such as a website’s IP address. Many queries use UDP. TCP is also used, for example after a truncated response."],
            ["DoH|dns over https","TCP/443 UDP/443","DNS over HTTPS sends DNS requests inside HTTPS. It can share the same port as ordinary web browsing."],
            ["DoT|dns over tls","TCP/853","DNS over TLS encrypts DNS queries between a client and resolver."],
            ["mDNS|multicast dns","UDP/5353","Multicast DNS lets nearby devices find names such as printer.local without a central DNS server."],
            ["DHCP|dhcpv4","UDP/67 UDP/68","Dynamic Host Configuration Protocol provides IPv4 settings such as an address and gateway. Servers use 67 and clients use 68."],
            ["DHCPv6","UDP/546 UDP/547","DHCP for IPv6 gives clients network settings. Clients use 546 and servers or relays use 547."],
            ["HTTP|http 1|http 2","TCP/80","Hypertext Transfer Protocol lets clients request resources from servers. Port 80 is the default for plain HTTP. HTTPS is used for protected web traffic."],
            ["HTTPS","TCP/443 UDP/443","HTTPS protects HTTP with TLS. HTTP/1.1 and HTTP/2 commonly use TCP 443 with TLS. HTTP/3 uses QUIC over UDP 443."],
            ["QUIC|http 3|http3","UDP/443","QUIC provides encrypted connections and reliable streams over UDP. HTTP/3 uses QUIC, commonly on UDP 443. QUIC can also use other ports."],
            ["TLS|ssl","","Transport Layer Security protects data in transit and supports peer authentication. It has no single fixed port. HTTPS commonly uses 443 and DNS over TLS uses 853. SSL is its older predecessor."],
            ["SSH|secure shell","TCP/22","Secure Shell provides encrypted remote login and command execution. A VS Code remote session can use SSH."],
            ["SFTP","TCP/22","SSH File Transfer Protocol transfers and manages files through SSH."],
            ["FTP","TCP/21 TCP/20","File Transfer Protocol uses 21 for control. In classic active mode the server typically sends data from port 20. Passive mode negotiates a separate server port."],
            ["FTPS","TCP/21 TCP/990","FTPS protects FTP using TLS. Explicit FTPS commonly starts on 21 and implicit FTPS on 990."],
            ["TFTP","UDP/69","Trivial File Transfer Protocol starts simple file transfers on UDP 69 and uses negotiated ports for the transfer."],
            ["Telnet","TCP/23","Telnet offers a remote text terminal. Basic Telnet transmits data in clear text."],
            ["SMTP","TCP/25 TCP/587 TCP/465","Simple Mail Transfer Protocol sends email. Mail servers relay on 25. Clients often submit on 587 with STARTTLS or 465 with implicit TLS."],
            ["IMAP|imaps","TCP/143 TCP/993","Internet Message Access Protocol synchronises mailboxes with a server. Port 993 starts with TLS."],
            ["POP3|pop3s","TCP/110 TCP/995","Post Office Protocol version 3 retrieves email from a server. Port 995 starts with TLS."],
            ["NTP","UDP/123","Network Time Protocol synchronises clocks. Accurate timestamps help analysts match events across machines."],
            ["SNMP","UDP/161 UDP/162","Simple Network Management Protocol monitors devices. Managers usually query agents on 161 and receive notifications on 162."],
            ["Syslog","UDP/514 TCP/6514","Syslog forwards event messages to a log collector. UDP 514 is common and TLS transport typically uses TCP 6514."],
            ["SMB|cifs","TCP/445","Server Message Block provides network access to shared files and printers. Modern SMB commonly runs directly over TCP."],
            ["NetBIOS","UDP/137 UDP/138 TCP/139","NetBIOS over TCP/IP supports legacy naming, datagrams and sessions. Legacy SMB sessions can use TCP 139."],
            ["RDP","TCP/3389 UDP/3389","Remote Desktop Protocol lets a user interact with a remote graphical desktop."],
            ["LDAP","TCP/389 UDP/389","Lightweight Directory Access Protocol queries directory records such as accounts and groups. Standard sessions use TCP. Some discovery queries use UDP."],
            ["LDAPS","TCP/636","LDAP over TLS protects directory queries with encryption from the start of the connection."],
            ["Kerberos","TCP/88 UDP/88","Kerberos uses tickets to authenticate users and services through a trusted server."],
            ["BGP","TCP/179","Border Gateway Protocol exchanges routing information between networks."],
            ["RIP","UDP/520","Routing Information Protocol exchanges IPv4 routes using hop counts."],
            ["IKE|ikev2|ipsec","UDP/500 UDP/4500","Internet Key Exchange negotiates IPsec security settings. It commonly starts on 500 and uses 4500 for NAT traversal. Native ESP is IP protocol 50."],
            ["SIP","UDP/5060 TCP/5060 TCP/5061","Session Initiation Protocol sets up voice or video sessions. TLS commonly uses 5061. Media can use separate negotiated ports."],
            ["RTP","","Real-time Transport Protocol carries media such as audio streams. It often uses negotiated UDP ports with no single universal port."],
            ["MQTT","TCP/1883 TCP/8883","MQTT lets devices publish messages to a broker and subscribe to topics. TLS commonly uses 8883."],
            ["MySQL","TCP/3306","MySQL clients send database queries to a server over its classic protocol."],
            ["PostgreSQL|postgres","TCP/5432","PostgreSQL clients connect to a database server to run queries."],
            ["Redis","TCP/6379","Redis clients access an in-memory data store."],
            ["VNC","TCP/5900","Virtual Network Computing shares a graphical desktop. The port can vary with the display number."],
            ["NFS","TCP/2049","Network File System provides remote file access. NFSv4 commonly uses TCP 2049."],
            ["RADIUS","UDP/1812 UDP/1813","RADIUS handles authentication and accounting for network access. These usually use 1812 and 1813 respectively."],
            ["Alternate HTTP|http alternate","TCP/8080","Web applications often use this alternative HTTP port. Your AEGIS read-only dashboard uses it."],
            ["HA cluster heartbeat|hacl hb","TCP/5300 UDP/5300","IANA registers 5300 for high-availability cluster heartbeat messages. The AEGIS spike lab uses UDP 5300 as a sample destination."],
            ["SYN|syn packet|tcp syn","","A TCP SYN starts a connection attempt by synchronising sequence numbers. A SYN alone does not show whether the connection succeeded. It uses the TCP connection’s ports."],
            ["ACK|tcp ack","","A TCP acknowledgement indicates the next sequence number the receiver expects. ACK is a flag inside TCP and has no separate port."],
            ["SYN ACK|synack","","A TCP SYN-ACK acknowledges the opening SYN and supplies the responder’s starting sequence number. The initiator normally replies with an ACK."],
            ["RST|tcp reset","","A TCP reset abruptly terminates or refuses a connection. A closed service can cause a reset."],
            ["FIN","","A TCP FIN tells the peer that the sender has finished sending its side of the stream."],
            ["Handshake|three way handshake|3 way handshake|tcp handshake","","A typical TCP connection opens in three steps. The client sends SYN, the server answers SYN-ACK and the client replies ACK. UDP itself skips this handshake."],
            ["Packet|packets|network packet","","A packet is a unit of network data. An IP packet has a header with addresses and a payload that may contain a TCP segment or UDP datagram. AEGIS stores selected metadata."],
            ["Frame|frames","","A frame carries data on a local link. An Ethernet frame has source and destination MAC addresses and can carry an IP packet."],
            ["Segment|segments","","A TCP segment contains a TCP header and possibly stream data. It travels inside an IP packet."],
            ["Datagram|datagrams","","A datagram is a self-contained message. UDP preserves message boundaries and carries source and destination port fields."],
            ["Payload","","A payload is the data carried after a protocol header. AEGIS packet-size metadata alone cannot reveal its contents."],
            ["Header|packet header","","A header contains control information. IP headers include addresses and TCP headers include ports, sequence numbers and flags."],
            ["TTL|time to live","","IP Time to Live limits how far an IPv4 packet can travel. Routers decrement it. IPv6 calls this the Hop Limit."],
            ["MAC address|mac","","A MAC address identifies an interface on a local link. Routers usually replace link-layer addresses when forwarding to a different link."],
            ["IP address|ip addresses","","An IP address identifies a network interface for routing. In 192.168.195.130:51000 the address is 192.168.195.130 and the port is 51000."],
            ["Source port|source ports|src port","","The source port belongs to the sender of this packet. A client often picks a temporary port such as 51000. A reply usually sends data back to that port."],
            ["Destination port|destination ports|dst port","","The destination port identifies the receiving transport endpoint. A client might send to UDP 53 on a DNS resolver. In the reply the resolver normally sends from 53."],
            ["Ephemeral port|ephemeral ports|port ranges","","Clients often use temporary source ports. IANA defines system ports 0–1023, user ports 1024–49151 and dynamic/private ports 49152–65535. Operating systems can use different temporary ranges."],
            ["Port|ports|port number|port numbers","","A port is a number from 0 to 65535 used by protocols such as TCP and UDP to distinguish endpoints on a host. TCP 53 and UDP 53 are separate endpoints. Try “What uses port 53?”"],
            ["Protocol|protocols","","A protocol is a set of rules for exchanging data. IP handles addressing, TCP or UDP carries application data, and DNS or HTTP defines what a message means."],
            ["NAT","","Network Address Translation rewrites IP addresses, and sometimes ports, as traffic crosses a router. Several private devices can share a public address."],
            ["Gateway|default gateway","","A default gateway is the router a host uses to reach destinations outside its local network when no more specific route applies."],
            ["Subnet|cidr","","A subnet groups addresses under a network prefix. In 192.168.195.0/24 the first 24 bits identify the network. The final eight bits vary."],
            ["Broadcast","","Broadcast sends a message to all devices in a broadcast domain. An IPv4 ARP request commonly uses an Ethernet broadcast."],
            ["Multicast","","Multicast delivers traffic to a group of interested receivers. IGMP manages IPv4 group membership."],
            ["Unicast","","Unicast sends a packet to one destination address. A typical client request to a web server is unicast."],
            ["MTU","","The maximum transmission unit limits the size of a packet a link can carry without fragmentation. A common Ethernet IP MTU is 1500 bytes."],
            ["Packet size|packet length|bytes","","Packet size is the recorded length in bytes. A 96-byte packet can include headers, so its application payload can be smaller."],
            ["TCP flags|flags","","TCP flags describe how to handle a segment. SYN opens a connection, ACK acknowledges data, FIN closes one direction and RST resets the connection."],
            ["Flow|network flow","","A flow groups related packets. A common identifier uses source and destination IPs, source and destination ports, and the transport protocol."]
        ];
        if(/^(?:show |list |show me |explain |tell me )?(?:all )?(?:learning topics|network topics|protocol guide|protocol list|protocols and ports|port guide|protocols with ports|all protocols|protocols and their ports)$/.test(q)){
            const mappings=entries.filter(e=>e[1]).map(e=>e[0].split("|")[0]+" "+e[1]).join(" · ");
            return "Common service ports (examples only). "+mappings+
                ". Ask about any name for an explanation. For packet fields and protocols without fixed ports, ask for “packet topics”.";
        }
        if(q==="packet topics") return "Ask about "+entries.filter(e=>!e[1]).map(e=>e[0].split("|")[0]).join(", ")+".";
        if(/\b(?:my subnet|our subnet|which subnet|what subnet|my ip|my ip address|my gateway|my packets|my protocols|top protocols|protocol breakdown|protocol stats|protocol statistics|protocol mix|protocol counts|which protocols|protocols used|protocol is most|protocol do i|protocol did i)\b/.test(q)) return "";
        if(/\b(?:what|which|explain)\b.*\b(?:ip )?protocol (?:number )?(\d+)\b/.test(q)){
            const n=Number(q.match(/\bprotocol (?:number )?(\d+)\b/)[1]);
            const name=({1:"ICMP",2:"IGMP",6:"TCP",17:"UDP",47:"GRE",50:"ESP",51:"AH",58:"ICMPv6",89:"OSPF",132:"SCTP"})[n];
            return name?"IP protocol "+n+" means "+name+". This number identifies the protocol carried by IP. A port identifies a transport endpoint.":"That IP protocol number is outside my offline reference.";
        }
        if(/\b(?:tcp|udp) ports?\b/.test(q)&&/\b(?:common|list|examples)\b/.test(q)){
            const t=q.match(/\b(tcp|udp) ports?\b/)[1].toUpperCase();
            return "Common "+t+" examples. "+entries.filter(e=>e[1].includes(t+"/")).map(e=>
              e[0].split("|")[0]+" "+e[1].split(" ").filter(x=>x.startsWith(t+"/")).map(x=>x.split("/")[1]).join("/")).join(" · ")+".";
        }
        const tuple=raw.match(/\b((?:\d{1,3}\.){3}\d{1,3}):(\d{1,5})\s*(?:→|->|to)\s*((?:\d{1,3}\.){3}\d{1,3}):(\d{1,5})\b/);
        if(tuple){
            const [,src,sp,dst,dp]=tuple;
            if([src,dst].some(ip=>ip.split(".").some(n=>Number(n)>255)) || Number(sp)>65535 || Number(dp)>65535)
                return "Check the IPv4 addresses and port numbers in that example.";
            const transport=q.match(/\b(tcp|udp)\b/)?.[1]?.toUpperCase();
            const size=q.match(/\b(\d+) bytes?\b/)?.[1];
            const lookup=entries.filter(e=>e[1].split(" ").some(p=>p.endsWith("/"+dp)&&(!transport||p.startsWith(transport+"/"))));
            return "In your example, "+src+" sends from port "+sp+" to "+dst+" on port "+dp+
                (transport?" using "+transport:" (transport unspecified)")+"."+
                (size?" The stated packet size is "+size+" bytes.":"")+
                (lookup.length?" A common destination mapping is "+lookup[0][0].split("|")[0]+".":"")+
                " The port alone cannot confirm which application sent it.";
        }
        const describe=([names,ports,text])=>names.split("|")[0]+" — "+text+
            (ports?" Common ports include "+ports.replaceAll(" ",", ")+".":"");
        function teach(e,mode="full"){
            const name=e[0].split("|")[0];
            const detail=protocolDetail(name);
            if(!detail) return describe(e);
            const [example,inspection]=detail;
            if(mode==="example") return name+" — "+example;
            if(mode==="capture") return name+" — "+inspection+" AEGIS stores selected metadata. Some details require a full capture or endpoint logs.";
            if(mode==="purpose") return name+" — "+e[2];
            return [describe(e),"Example — "+example,"In a capture — "+inspection].filter(Boolean).join("\n\n");
        }
        const hint=" A port number alone cannot identify the application.";
        const field=(p,k)=>p[k]??"—";
        const remembered=lesson.packet;
        lesson.packet=null;
        const questionAbout= /^(?:and |so )?(?:explain this protocol|what protocol is (?:this|it)|what is this protocol|what service (?:is this|is it|does it use)|explain this service|what is this service|what does this port mean|why (?:is it|is this|was it) (?:a )?broadcast|why broadcast|is (?:this|it|this packet) (?:a )?broadcast|what is the destination|what should i (?:check|look for)|how can i verify (?:this|it)|explain this port|why (?:port )?137|is (?:this packet|it) suspicious)$/;
        const freshPacket=/\b(?:explain|describe|break down|interpret)\b.*\b(?:latest|last|most recent) packet\b/.test(q);
        if(freshPacket || (remembered && questionAbout.test(q))){
            const p=freshPacket?data?.recent_packets?.[0]:remembered.p;
            if(!p) return "I don’t have a recent packet record to explain.";
            const net=freshPacket?data?.monitored_network:remembered.net;
            const simulated=freshPacket?demo:remembered.demo;
            const prefix=simulated?"Simulation. ":"";
            const proto=String(p.protocol||"unknown").toUpperCase();
            const transport=["TCP","UDP"].includes(proto);
            const side=k=>field(p,k+"_ip")+(transport?" port "+field(p,k+"_port"):"");
            const topic=entries.find(x=>x[0].split("|")[0].toUpperCase()===proto);
            lesson.last=topic;
            lesson.packet={p:{...p},net,demo:simulated};
            const ipv4=s=>{
                if(!/^\d{1,3}(?:\.\d{1,3}){3}$/.test(s)) return null;
                const octets=s.split(".").map(Number);
                return octets.every(n=>n<=255)?octets.reduce((a,n)=>256*a+n,0):null;
            };
            const [base,bits]=String(net||"").split("/");
            const addr=ipv4(base), dst=ipv4(p.destination_ip);
            const size=2**(32-Number(bits));
            const broadcast=dst===4294967295?"This is the IPv4 limited broadcast address.":
                addr!==null && /^\d{1,2}$/.test(bits) && Number(bits)<=30 &&
                dst===Math.floor(addr/size)*size+size-1?
                p.destination_ip+" is the broadcast address for "+net+". The sender addressed the subnet as a group." : "";
            const match=n=>transport?entries.filter(x=>x[1].split(" ").includes(proto+"/"+n)):[];
            const dest=match(p.destination_port);
            const services=dest.length?dest:match(p.source_port);
            const port=dest.length?p.destination_port:p.source_port;
            const nbns=proto==="UDP" && port===137;
            const signal=services.length?
                proto+" "+port+" is commonly associated with "+(nbns?"NetBIOS Name Service (NBNS)":services.map(x=>x[0].split("|")[0]).join(" or "))+". "+
                (nbns?"A device can use it to find or register a computer name on the local network.":
                 simulated&&port===5300?"The spike lab uses it as a sample destination.":services[0][2]):
                transport?"Neither endpoint has a matching service in the offline guide.":topic?.[2]||"Only packet metadata is available.";
            const limit=nbns?"The stored fields cannot tell us whether this was a name lookup, registration or another operation.":transport?hint.trim():"";
            if(!freshPacket){
                if(/broadcast|destination/.test(q)) return prefix+(broadcast||"I can’t identify this destination as an IPv4 broadcast from the configured subnet and address.");
                if(/service|port|137/.test(q)) return prefix+signal+" "+limit;
                if(/suspicious|check|verify|look for/.test(q)) return prefix+"One packet cannot establish intent. "+
                    (nbns?"In a full Wireshark capture, filter with udp.port == 137 and check the NBNS operation, name and replies.":"Check the endpoints, timing and application logs against expected activity.");
                if(topic) return prefix+teach(topic)+"\n\nFor this packet — "+signal+" "+limit;
            }
            const clock=new Date(p.timestamp);
            const time=Number.isNaN(clock.getTime())?"": " at "+clock.toISOString().slice(0,19).replace("T"," ")+" UTC";
            return prefix+"Latest stored packet"+time+" — "+side("source")+" sent "+
                field(p,"packet_size")+" bytes to "+side("destination")+" using "+proto+"."+
                (broadcast?"\n\nDestination — "+broadcast:"")+"\n\n"+(transport?"Service clue":"Protocol")+" — "+signal+
                (limit?" "+limit:"");
        }
        if(previous){
            const follow=q.replace(/^(and |so |then |can you |please )+/,"");
            let mode="";
            if(/^(?:how (?:does it|does that|it) work|give (?:me )?(?:an? )?(?:real life |practical )?example|example|show me an example|where is it used)$/.test(follow)) mode="example";
            if(/^(?:what (?:is it|is that|s it) (?:used )?for|why (?:is it used|do we need it)|what does it do|what is its purpose)$/.test(follow)) mode="purpose";
            if(/^(?:what should i (?:check|look for)(?: in (?:a |the )?(?:capture|packets?))?|how (?:do|can) i (?:identify|spot|see) it(?: in wireshark)?|what does it look like in a capture)$/.test(follow)) mode="capture";
            if(/^(?:explain (?:it|that|this protocol)(?: in detail)?|tell me more|more details|explain more)$/.test(follow)) mode="full";
            if(mode){ lesson.last=previous; return teach(previous,mode); }
        }

        if(/\b(?:why|how come)\b.*\b(?:all|only|mostly)\b.*\budp\b/.test(q)){
            const count=data?.protocol_distribution?.find(x=>x.protocol==="UDP")?.packet_count||0;
            const total=data?.totals?.total_packets;
            if(!total) return "No stored packet totals are available. UDP carries independent datagrams.";
            return (demo?"Simulation. ":"")+count+" of "+total+" stored packets are UDP. "+
                (demo && count===400 && total===400 && data?.recent_packets?.[0]?.destination_port===5300?
                    "The spike lab keeps the protocol and endpoints fixed to isolate changes in packet count.":
                    "The packet table shows only the most recent 100 records. Check the time range, interface and filters before drawing conclusions.");
        }
        if(/\b(?:alerts?|threats?|investigate|baseline|spikes?|monitoring|captured|stored|observed|detected|my network|my traffic|on my|in my|our network|most used|most common protocol|top protocol|last run|latest run|most packets|how many packets|distribution|percentage|last packet|latest packet|suspicious)\b/.test(q) ||
            /\bhow many\b/.test(q)&&!q.includes("ports") ||
            /\b(?:did|do i|do we|are there|have we|am i|show me my|which protocol is)\b/.test(q)) return "";
        if(/^(?:list|show|teach me|learn|guide to)? ?(?:all |common )?(?:networking|protocols|ports)$/.test(q) && /\b(?:protocols|ports|networking)\b/.test(q) && !/\b(?:tcp|udp)\b/.test(q)){
            return "Start with Ethernet and ARP for local delivery, IP and ICMP for routing and diagnostics, then TCP and UDP for transport. Common services include SSH (TCP 22), DNS (UDP or TCP 53), HTTP (TCP 80) and HTTPS (TCP or UDP 443). Ask about a name, a port number, TCP vs UDP, or say “Explain the latest packet”.";
        }
        if(previous && /^(?:and |so |then )?(?:(?:what|which) (?:port|ports|port number|protocol)(?: (?:does |do |is |for )?(?:it|this|that|they)(?: use| uses| using| on)?)?|how does it work|explain it|what is it used for|its port|what about its port)$/.test(q)){
            lesson.last=previous;
            return previous[1]?"For "+previous[0].split("|")[0]+", common ports include "+previous[1].replaceAll(" ",", ")+". "+previous[2]:describe(previous);
        }
        if(/\b(?:is|are)\b.*\bports?\b.*\b(?:open|closed|blocked|listening|allowed)\b/.test(q))
            return "A port lookup cannot tell me whether a service is listening. AEGIS only shows the packet metadata it recorded.";
        const hit=q.match(/\b(?:port(?: number)?|tcp|udp) (\d{1,6})\b/)||
            q.match(/^(?:what is |explain )?(\d{1,6})(?: (?:tcp|udp|port))?$/);
        if(/\bport\s+\d{6,}\b/.test(raw)) return "Port numbers range from 0 to 65535.";
        if(hit && !/\b(?:http|tls|ip) \d/.test(q)){
            if(/\bport\s*-\s*\d/.test(raw)) return "Port numbers range from 0 to 65535.";
            const n=Number(hit[1]),transport=q.match(/\b(tcp|udp)\b/)?.[1]?.toUpperCase();
            if(n>65535) return "Port numbers range from 0 to 65535.";
            if(!n) return "Port 0 is reserved. Applications can ask the operating system to select an available local port by binding to zero.";
            const matches=entries.filter(x=>x[1].split(" ").some(p=>p.endsWith("/"+n)&&(!transport||p.startsWith(transport+"/"))));
            const label=(transport||"Port")+" "+n;
            if(n===8081 || n===8082 || n===8083){
                if(transport!=="UDP") return "In AEGIS, TCP "+n+" is used for the "+
                    ({8081:"synthetic alert lab",8082:"operator dashboard",8083:"behavioural spike lab"})[n]+
                    " when started on that port. This lookup cannot check whether it is running.";
            }
            if(matches.length){
                if(matches.length===1) lesson.last=matches[0];
                return label+" — "+matches.map(x=>x[0].split("|")[0]).join(", ")+". "+matches[0][2]+
                    " Common mapping for "+matches[0][0].split("|")[0]+" is "+matches[0][1].replaceAll(" ",", ")+". "+hint.trim();
            }
            if(n>=49152) return label+" is in the dynamic/private range (49152–65535). Clients often use these as temporary source ports."+hint;
            return label+" has no matching entry in my offline guide. That does not tell us whether it is open, assigned or safe.";
        }
        if(/\btcp\b/.test(q)&&/\budp\b/.test(q)&&!q.includes("dns")&&!q.includes("https")){
            return "TCP gives applications an ordered stream and retransmits lost data. UDP sends individual datagrams without guaranteeing delivery or order. Both use ports. For example, SSH uses TCP 22 and a typical DNS query uses UDP 53.";
        }
        if(/\bsource\b/.test(q)&&/\bdestination\b/.test(q)&&/\bports?\b/.test(q))
            return "A source port belongs to the sender and a destination port belongs to the receiver. In the spike lab, 192.168.195.130 sends from UDP 51000 to 192.168.195.20 on UDP 5300. Replies usually reverse those roles.";
        if(/\b(?:difference|vs|versus|compare)\b/.test(q) && /\b(?:packet|packets)\b/.test(q) && /\b(?:frames?|segments?|datagrams?)\b/.test(q))
            return "Think of layers. An Ethernet frame carries an IP packet, which can carry a TCP segment or a UDP datagram. Each layer adds its own header.";
        if(/\b(?:safe|dangerous|malicious|attack|secure)\b/.test(q.replace("secure shell","ssh"))) return "";
        const topics=[];
        for(const e of entries){
            for(const word of e[0].toLowerCase().split("|")){
                const pos=(" "+q+" ").indexOf(" "+word+" ");
                if(pos!==-1) topics.push({e,word,pos});
            }
        }

        const priority=x=>["protocol","protocols","port","ports","port number","port numbers","packet","packets"].includes(x.word)?0:
            ["tcp","udp","ip"].includes(x.word)?1:2;
        topics.sort((a,b)=>priority(b)-priority(a)||b.word.length-a.word.length||a.pos-b.pos);
        if(!topics.length) {
            if(/\b(?:what|which) ports? (?:does|is|do|for)\b/.test(q)) return "I don’t recognise that service in my offline guide. Try a protocol name such as DNS or a port such as UDP 53.";
            return "";
        }
        const first=topics[0];
        if(first.word==="port" || first.word==="ports"){
            if(/^(what|which) ports? (does|is|do|for) /.test(q)) return "I don’t recognise that service in my offline guide. Try a name such as DNS.";
        }
        if(/\b(?:compare|difference|vs|versus)\b/.test(q)){
            const other=topics.find(x=>x.e!==first.e && !first.word.includes(x.word) && priority(x)>0);
            if(other) return describe(first.e)+" "+describe(other.e);
        }
        if(/\b(?:protocols?|packets?|bytes)\b/.test(q) && !/^(?:ip|tcp|udp|dns|icmp|arp) protocol$/.test(q) &&
           !/\b(?:what is|what are|what s|explain|define|describe|how|why|meaning|mean|tell me|teach|work|port|ports|used for|purpose|details|about|what does)\b/.test(q) &&
           q!==first.word) return "";
        if(/\b(?:list|show|top|used|dominant|total|count|usage|share|recent|latest|summary|summarize|summarise)\b/.test(q)&&
            !/\b(?:used for|used by|port|ports|what is|explain|what are)\b/.test(q)) return "";
        lesson.last=first.e;
        if(/\b(?:example|examples)\b/.test(q)&&!q.includes("explain")) return teach(first.e,"example");
        if(/\b(?:wireshark|look for|identify in a capture)\b/.test(q)) return teach(first.e,"capture");
        if(/\bports?\b/.test(q)&&! /\b(?:explain|detail|what is it for|how does|used for|tell me about)\b/.test(q)) return describe(first.e);
        return teach(first.e);
    }
    const reducedMotion = matchMedia("(prefers-reduced-motion: reduce)");
    let closing = false, motion;
    function alignPanel() {
        const r = orb.getBoundingClientRect();
        const clamp = (p,max) => Math.max(12,Math.min(p,max-12));
        const left = clamp(r.left + (x>.5 ? r.width-brief.offsetWidth : 0),
            document.documentElement.clientWidth-brief.offsetWidth);
        const top = clamp(r.top + (y>.5 ? r.height-brief.offsetHeight : 0),
            document.documentElement.clientHeight-brief.offsetHeight);
        brief.style.left = left+"px";
        brief.style.top = top+"px";
    }
    function transition(out) {
        if (reducedMotion.matches || !brief.animate) return;
        const a = orb.getBoundingClientRect(), b = brief.getBoundingClientRect();
        const dx = a.left+a.width/2-b.left-b.width/2;
        const dy = a.top+a.height/2-b.top-b.height/2;
        const small = {
            transform:"translate("+dx+"px,"+dy+"px) scale("+a.width/b.width+","+a.height/b.height+")",
            opacity:0.15,borderRadius:"50%"
        };
        const full = {transform:"translate(0,0) scale(1,1)",opacity:1,borderRadius:"26px"};
        motion = brief.animate(out ? [full,small] : [small,full],{
            duration:out?300:480,easing:out?"cubic-bezier(.55,.05,.8,.4)":"cubic-bezier(.18,.84,.22,1)"
        });
        if (!out) body.animate([{opacity:0,transform:"translateY(8px)"},{opacity:1,transform:"none"}],
            {duration:260,delay:130,fill:"backwards"});
        return motion.finished.catch(()=>{});
    }
    function expand() {
        if (brief.open || closing) return;
        brief.showModal();
        head.prepend(orb.querySelector("canvas"));
        orb.dataset.expanded = "yes";
        orb.setAttribute("aria-expanded","true");
        fit();
        body.scrollTop = body.scrollHeight;
        if (matchMedia("(pointer:fine)").matches) input.focus({preventScroll:true});
        alignPanel();
        transition(false);
        redraw();
    }
    async function collapse(after) {
        if (closing || !brief.open) return;
        closing = true;
        if (finish) finish();
        if (motion?.playState === "running") motion.cancel();
        await transition(true);
        orb.prepend(head.querySelector("canvas"));
        delete orb.dataset.expanded;
        orb.setAttribute("aria-expanded","false");
        brief.close();
        closing = false;
        redraw();
        if (after) after();
    }
    window.addEventListener("resize",()=>{if(brief.open) alignPanel();});
    brief.oncancel = e => {e.preventDefault();collapse();};
    brief.onclick = e => {
        const r=brief.getBoundingClientRect();
        if (e.target===brief && (e.clientX<r.left || e.clientX>r.right ||
            e.clientY<r.top || e.clientY>r.bottom)) collapse();
    };
    close.onclick = () => collapse();
    const fmt = n => n == null ? "—" : n.toLocaleString("en-US");
    const utc = t => t && Number.isFinite(Date.parse(t)) ?
        new Date(t).toISOString().slice(0,19).replace("T"," ")+" UTC" : "—";
    const volume = n => {
        const i = n>=1073741824?3:n>=1048576?2:n>=1024?1:0;
        return (n/1024**i).toFixed(i?1:0)+" "+["B","KiB","MiB","GiB"][i];
    };
    function item(parent,tag,text) {
        const el = document.createElement(tag);
        el.textContent = text;
        parent.append(el);
        return el;
    }
    // Refresh the data for the next turn only. Keep previous messages intact.
    window.addEventListener("aegis-update", ({detail:d})=>{
        snapshot=Number.isInteger(d?.new_high) && d.noesis ? d : null;
        danger=Boolean(snapshot?.new_high);
        const state=snapshot?.noesis.state || "unknown";
        brief.dataset.state=orb.dataset.state=!snapshot?"unknown":danger?"high":"normal";
        const worker = d?.worker?.state || "unknown";
        brief.dataset.freshness=orb.dataset.freshness=worker==="running"?state:"unknown";
        const label=document.querySelector(".identity small")?.textContent?.trim()==="SYNTHETIC DEMO"?"Synthetic demo":!snapshot?"Data unavailable":danger?fmt(d.new_high)+" new · High":
            worker!=="running"?"Bot "+worker:
            d.worker.last_packets===0?"Running · quiet":
            state==="stale"?"Running · old data":state!=="recent"?"Running · check data":
            d.status_counts.New?fmt(d.status_counts.New)+" new alerts":"Bot running";
        byId("signal").textContent=label;
        status.textContent=label;
        status.title=snapshot ? d.monitored_network+" · "+d.capture_interface+" · "+utc(d.generated_at) : "";
        redraw();
    });

    // Sample the two supplied concept views as surface textures.
    const image = new Image();
    image.onload = () => {
        let canvas = orb.querySelector("canvas") || head.querySelector("canvas");
        function fallback() {
            const flat = canvas.cloneNode();
            canvas.replaceWith(flat);
            canvas = flat;
            const ctx = flat.getContext("2d");
            redraw = () => {
                ctx.clearRect(0,0,384,384);
                ctx.save();
                ctx.scale(1.28,1.28);
                ctx.clip(new Path2D("M34 161C34 92 81 51 143 47C202 48 221 1 238 58C242 93 266 103 266 156C266 217 199 265 151 265C94 265 34 215 34 161Z"));
                ctx.drawImage(image,(40+(danger?380:0))*2.305,6*2.305,691,691,0,0,300,300);
                ctx.restore();
            };
            redraw();
        }
        try {
            const gl = canvas.getContext("webgl2",{alpha:true,antialias:true});
            if (!gl) return fallback();
            canvas.addEventListener("webglcontextlost",fallback,{once:true});
            const program = gl.createProgram();
            function shader(type,source) {
                const s = gl.createShader(type);
                gl.shaderSource(s,source);
                gl.compileShader(s);
                if (!gl.getShaderParameter(s,gl.COMPILE_STATUS)) throw Error(gl.getShaderInfoLog(s));
                gl.attachShader(program,s);
            }
            // Closed 3D surface with a tilted crown and gently changing curvature.
            shader(gl.VERTEX_SHADER,`#version 300 es
            uniform float t;
            out vec3 position;
            out vec2 uv;
            void main(){
                int i=gl_VertexID/6, k=gl_VertexID%6;
                float a=6.2831853*float(i%144+int(k==1||k==3||k==4))/144.;
                float b=3.14159265*float(i/144+int(k==2||k==4||k==5))/72.;
                vec2 dir=vec2(cos(a),sin(a));
                float tip=exp(-18.*pow(abs(a-1.08),2.));
                vec2 xy=dir*sin(b)*vec2(115.,109.+5.*dir.y);
                xy.y+=27.*tip*sin(b)*sin(b);
                uv=vec2(189.,158.)+xy*vec2(1.,-1.);
                vec3 p=vec3(xy/140.,.74*cos(b));
                p*=1.+.017*sin(3.*a+t*.77)*sin(b)*sin(b);
                float y=.12*sin(.55*t);
                p.xz=mat2(cos(y),sin(y),-sin(y),cos(y))*p.xz;
                position=p;
                gl_Position=vec4(p.xy-vec2(0,.037),-p.z,1.);
            }`);
            shader(gl.FRAGMENT_SHADER,`#version 300 es
            precision highp float;
            uniform sampler2D art;
            uniform float t, alarm;
            in vec3 position;
            in vec2 uv;
            out vec4 color;
            void main(){
                vec3 n=normalize(cross(dFdx(position),dFdy(position)));
                vec2 q=(uv-vec2(189.,158.))*.94;
                float r=length(q);
                float w=.09*sin(t*.63+r*.045)*exp(-r*r/4400.);
                vec2 sampleAt=vec2(189.,158.)+mat2(cos(w),sin(w),-sin(w),cos(w))*q;
                vec3 c=texture(art,sampleAt/vec2(760.,389.)).rgb;
                vec3 red=texture(art,(sampleAt+vec2(380.,0.))/vec2(760.,389.)).rgb;
                c=mix(c,red,alarm);
                float rim=pow(1.-abs(n.z),2.);
                vec3 light=normalize(vec3(-.52+.19*sin(t*.55),.65,.68));
                float shine=pow(max(dot(n,light),0.),48.);
                c+=shine*.38+rim*mix(vec3(.48,1.,.87),vec3(1.,.31,.22),alarm);
                color=vec4(c,1.);
            }`);
            gl.linkProgram(program);
            if (!gl.getProgramParameter(program,gl.LINK_STATUS)) throw Error(gl.getProgramInfoLog(program));
            gl.useProgram(program);
            gl.enable(gl.DEPTH_TEST);
            gl.bindTexture(gl.TEXTURE_2D,gl.createTexture());
            gl.texImage2D(gl.TEXTURE_2D,0,gl.RGBA,gl.RGBA,gl.UNSIGNED_BYTE,image);
            gl.generateMipmap(gl.TEXTURE_2D);
            const time = gl.getUniformLocation(program,"t"), alarm = gl.getUniformLocation(program,"alarm");
            const reduced = matchMedia("(prefers-reduced-motion: reduce)");
            let last=-100, frame, visible=true;
            function draw(now) {
                if (!canvas.isConnected) return;
                if (now-last>=40 || reduced.matches) {
                    last=now;
                    gl.uniform1f(time,reduced.matches ? 0 : now/1000);
                    gl.uniform1f(alarm,Number(danger));
                    gl.clear(gl.COLOR_BUFFER_BIT|gl.DEPTH_BUFFER_BIT);
                    gl.drawArrays(gl.TRIANGLES,0,144*72*6);
                }
                if (!reduced.matches && visible && !document.hidden) frame=requestAnimationFrame(draw);
            }
            redraw=()=>{cancelAnimationFrame(frame);last=-100;draw(performance.now());};
            reduced.addEventListener("change",redraw);
            document.addEventListener("visibilitychange",redraw);
            new IntersectionObserver(([entry])=>{visible=entry.isIntersecting;redraw();}).observe(canvas);
            redraw();
        } catch(e) {console.warn("NOESIS fallback",e);fallback();}
    };
    image.src="/static/noesis.png";
})();
