(() => {
    "use strict";
    const original = renderFinding;
    renderFinding = function (a) {
        original(a);
        const root = document.querySelector("#detail-body .finding");
        const area = element("section");
        root.insertBefore(area, root.querySelector("details"));
        const url = "/operator/"+encodeURIComponent(a.alert_id)+"/";
        const history = element("ol",null,"review-log");
        const status = element("p","Loading history…");
        status.setAttribute("role","status");
        area.append(element("h4","Review history · UTC"),history,status);
        async function load() {
            try {
                const result = await request(url+"history");
                for (const row of result.events) {
                    const event = element("li");
                    event.append(element("strong",row.previous+" → "+row.current_status),
                        element("p",timeLabel(row.changed_at)+" · "+row.operator),
                        element("p",row.note));
                    history.append(event);
                }
                status.textContent = result.events.length ? "" : "No recorded status changes in this workflow.";
            } catch { status.textContent="History unavailable. Reopen this alert."; return; }
            if (!["New","Acknowledged"].includes(a.status)) return;
            const first = a.status==="New";
            const note=element("textarea"), key=element("input");
            note.maxLength=300; note.rows=3; note.cols=28;
            note.placeholder=first?"What will you review?":"Why is this resolved?";
            note.setAttribute("aria-label","Review note");
            key.type="password"; key.autocomplete="off"; key.placeholder="Private session key";
            key.setAttribute("aria-label","Private session key");
            const btn=element("button",first?"Acknowledge":"Resolve");
            btn.type="button";
            const entry=element("div",null,"review-entry");
            const noteLabel=element("label",first?"Investigation note":"Resolution note");
            const keyLabel=element("label","Private session key");
            key.placeholder="Enter your key again for each update";
            noteLabel.append(note);
            keyLabel.append(key);
            entry.append(noteLabel,keyLabel,btn);
            const feedback=element("p","","review-message");
            feedback.setAttribute("role","status");
            area.append(element("h4","Update status"),element("p","Notes are visible to local dashboard viewers. Keep secrets out of notes."),
                        entry,feedback);
            btn.onclick=async()=>{
                const text=note.value.trim(), secret=key.value.trim();
                if(!text || !secret){feedback.textContent="Enter a note and the session key.";return;}
                if(!first && !window.confirm("Resolve this alert and record your note?"))return;
                btn.disabled=true; key.value=""; feedback.textContent="Saving…";
                try {
                    const response=await fetch(url+(first?"acknowledge":"resolve"),{
                        method:"POST",mode:"same-origin",redirect:"error",
                        headers:{"Content-Type":"application/json","Authorization":"Bearer "+secret},
                        body:JSON.stringify({note:text})
                    });
                    const result=await response.json();
                    if(!response.ok){feedback.textContent=result.error; if(response.status===403) key.focus(); return;}
                    if(root.isConnected && $("details").open) await inspect("alerts",a.alert_id);
                    await refresh();
                }catch{feedback.textContent="Status unconfirmed. Close and reopen this finding.";}
                finally{btn.disabled=false;}
            };
        }
        load();
    };
})();
