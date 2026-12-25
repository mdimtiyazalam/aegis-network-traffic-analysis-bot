// Served only by the temporary lab, after the standard dashboard script.
(() => {
    "use strict";
    const token = document.querySelector('meta[name="triage-token"]').content;
    const original = renderFinding;
    renderFinding = function (alert) {
        original(alert);
        const root = document.querySelector("#detail-body .finding");
        const area = element("section");
        area.append(element("h4","Alert workflow · Simulation"));
        const note = element("p");
        note.setAttribute("role","status");
        area.append(note);
        root.insertBefore(area,root.querySelector("details"));
        const done = alert.status === "Resolved";
        const first = alert.status === "New";
        note.textContent = done ? "Resolved. The evidence is still available." :
            first ? "Acknowledge to mark this finding as under review." :
                    "After reviewing the evidence, mark this simulation resolved.";
        if (done || (!first && alert.status !== "Acknowledged")) return;
        const action = first ? "acknowledge" : "resolve";
        const button = element("button",first ? "Acknowledge" : "Resolve");
        button.type = "button";
        area.append(button);
        button.onclick = async () => {
            if (!first && !window.confirm("Mark this simulated alert as resolved?")) return;
            button.disabled = true;
            note.textContent = "Saving…";
            try {
                const res = await fetch("/triage/"+encodeURIComponent(alert.alert_id)+"/"+action,
                    {method:"POST",headers:{"X-Aegis-Lab":token},mode:"same-origin"});
                const result = await res.json();
                if (!res.ok) {
                    note.textContent = result.error || "Close and inspect again.";
                    return;
                }
                if (root.isConnected && $("details").open) {
                    await inspect("alerts",alert.alert_id);
                }
            } catch {
                note.textContent = "Unable to verify status. Close and inspect again.";
            } finally {
                await refresh();
            }
        };
    };
})();
