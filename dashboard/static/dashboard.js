"use strict";

const $ = id => document.getElementById(id);

const number = n => Number(n).toLocaleString();

let overview = null;
let refreshing = false;
let pending = false;
let detailRequest = 0;


/* 1. Formatting helpers */

function timeLabel(value) {

    if (!value) return "—";

    return new Date(value).toLocaleString("en-GB", {
        timeZone: "UTC",
        dateStyle: "short",
        timeStyle: "medium"
    });
}


function bytes(value) {

    let n = Number(value);

    const units = ["B", "KiB", "MiB", "GiB", "TiB"];

    let i = 0;

    while (n >= 1024 && i < units.length - 1) {

        n /= 1024;

        i++;
    }

    return n.toLocaleString(undefined, {
        maximumFractionDigits: 1
    }) + " " + units[i];
}


/* 2. Safe HTML element creation */

function element(tag, value, className) {

    const node = document.createElement(tag);

    if (value !== undefined && value !== null) {

        node.textContent = String(value);
    }

    if (className) {

        node.className = className;
    }

    return node;
}


function detailsButton(type, id) {

    const button = element(
        "button",
        "Inspect",
        "detail-button"
    );

    button.type = "button";

    button.addEventListener("click", () => inspect(type, id));

    return button;
}


/* 3. Dynamic table rendering */

function table(id, records, columns, empty) {

    const body = $(id);

    body.replaceChildren();

    if (!records.length) {

        const td = element("td", empty, "empty");

        td.colSpan = columns;

        const tr = element("tr");

        tr.append(td);

        body.append(tr);

        return;
    }

    for (const record of records) {

        const tr = element("tr");

        for (const value of record) {

            const cell = element("td");

            if (value instanceof Node) {

                cell.append(value);

            } else {

                cell.textContent = value ?? "—";
            }

            tr.append(cell);
        }

        body.append(tr);
    }
}


/* 4. Dashboard API requests */

async function request(path) {

    const response = await fetch(path, {
        cache: "no-store"
    });

    if (!response.ok) {

        throw new Error("HTTP " + response.status);
    }

    return response.json();
}


/* 5. Protocol chart configuration */

const protocolColors = {
    TCP: "#12544f",
    UDP: "#547d82",
    ICMP: "#2a835f",
    ARP: "#b18a40",
    IPv4: "#67786d",
    IPv6: "#786488",
    Other: "#9b9285"
};

const extraColors = [
    "#b7c78a",
    "#82b7d3",
    "#d8ad8c",
    "#b8a0cf"
];

let chartPoints = [];

let chartDefaultNote = "";


function themeColor(teal, midnight) {

    return document.documentElement.dataset.theme === "midnight"

        ? midnight

        : teal;
}


function protocolColor(name) {

    if (document.documentElement.dataset.theme === "midnight") {

        const midnightColors = {

            TCP: "#a72521",

            UDP: "#6c97ba",

            ICMP: "#e43b30",

            ARP: "#b4b4b4",

            IPv4: "#7fa99e",

            IPv6: "#c0a36c",

            Other: "#777777"
        };

        if (Object.hasOwn(midnightColors, name)) {

            return midnightColors[name];
        }
    }



    if (Object.hasOwn(protocolColors, name)) {

        return protocolColors[name];
    }

    let hash = 0;

    for (const char of name) {

        hash = (hash * 31 + char.codePointAt(0)) >>> 0;
    }

    return extraColors[hash % extraColors.length];
}


/* 6. Protocol legend */

function protocolLine(item, total) {

    const pct = total
        ? 100 * item.packet_count / total
        : 0;

    const line = element(
        "div",
        null,
        "protocol-line"
    );

    const dot = element(
        "canvas",
        null,
        "protocol-dot"
    );

    dot.width = dot.height = 20;

    dot.setAttribute("aria-hidden", "true");

    const ctx = dot.getContext("2d");

    ctx.fillStyle = protocolColor(item.protocol);

    ctx.fillRect(0, 0, 20, 20);

    line.append(
        dot,
        element("strong", item.protocol),
        element("span", pct.toFixed(1) + "%")
    );

    line.title = number(item.packet_count) + " packets";

    return line;
}


/* 7. Dynamic protocol doughnut chart */

function renderProtocols(data) {

    const total = data.totals.total_packets;

    const all = data.protocol_distribution;

    // Prevent overcrowding when many protocols are present.

    const items = all.length > 6 ? [

        ...all.slice(0, 5),

        {
            protocol: "Other",

            packet_count: all.slice(5).reduce(
                (sum, item) => sum + item.packet_count,
                0
            )
        }

    ] : all;

    $("ring-total").textContent = number(total);

    const legend = $("protocols");

    legend.replaceChildren();

    if (!items.length) {

        legend.append(
            element("p", "No packets stored yet.")
        );
    }

    for (const item of items) {

        legend.append(
            protocolLine(item, total)
        );
    }

    // Preserve the complete protocol distribution.

    $("all-protocols").hidden = all.length === 0;

    const detail = $("protocol-details");

    detail.replaceChildren();

    for (const item of all) {

        detail.append(
            element(
                "div",
                item.protocol + " · " +
                number(item.packet_count) + " packets"
            )
        );
    }

    // Draw the doughnut chart.

    const canvas = $("protocol-chart");

    const ctx = canvas.getContext("2d");

    ctx.clearRect(
        0,
        0,
        canvas.width,
        canvas.height
    );

    ctx.lineWidth = 43;

    ctx.strokeStyle = themeColor("rgba(18,84,79,.13)", "rgba(220,220,220,.13)");

    ctx.beginPath();

    ctx.arc(
        200,
        200,
        161,
        0,
        Math.PI * 2
    );

    ctx.stroke();

    let start = -Math.PI / 2;

    for (const item of items) {

        if (!total || !item.packet_count) continue;

        const end = start +
            Math.PI * 2 * item.packet_count / total;

        ctx.strokeStyle = protocolColor(item.protocol);

        ctx.beginPath();

        ctx.arc(
            200,
            200,
            161,
            start,
            end
        );

        ctx.stroke();

        start = end;
    }
}


/* 8. Detection run activity chart */

function renderActivity(recentRuns) {

    const runs = recentRuns.slice().reverse();

    const canvas = $("activity-chart");

    const ctx = canvas.getContext("2d");

    const w = canvas.width;

    const h = canvas.height;

    ctx.clearRect(0, 0, w, h);

    chartPoints = [];

    $("chart-total").textContent = number(
        runs.reduce(
            (sum, run) => sum + run.analyzed_packets,
            0
        )
    );

    canvas.hidden = !runs.length;

    chartDefaultNote = runs.length

        ? "Oldest to newest in recorded run order · Hover over points for details."

        : "No completed detection runs yet.";

    $("chart-note").textContent = chartDefaultNote;

    if (!runs.length) return;


    // Chart dimensions and scale

    const left = 66;

    const right = w - 30;

    const top = 24;

    const bottom = h - 35;

    const maximum = Math.max(
        2,
        ...runs.map(run => run.analyzed_packets)
    );

    const step = Math.max(
        1,
        Math.ceil(maximum / 4)
    );

    const scale = step * 4;


    // Draw chart grid and vertical axis

    ctx.font = "20px sans-serif";

    ctx.fillStyle = themeColor("#625a53", "#bfbfbf");

    ctx.textAlign = "right";

    for (let i = 0; i <= 4; i++) {

        const y = bottom -
            (bottom - top) * i / 4;

        ctx.fillText(
            number(i * step),
            left - 12,
            y + 7
        );

        ctx.strokeStyle = themeColor("rgba(18,84,79,.13)", "rgba(220,220,220,.13)");

        ctx.lineWidth = 1;

        ctx.beginPath();

        ctx.moveTo(left, y);

        ctx.lineTo(right, y);

        ctx.stroke();
    }


    // Calculate actual detection run positions

    chartPoints = runs.map((run, i) => ({

        run,

        x: runs.length === 1

            ? (left + right) / 2

            : left + (right - left) * i / (runs.length - 1),

        y: bottom -
            (bottom - top) * run.analyzed_packets / scale
    }));


    // Draw gradient area and activity line

    if (chartPoints.length > 1) {

        const gradient = ctx.createLinearGradient(
            0,
            top,
            0,
            bottom
        );

        gradient.addColorStop(
            0,
            themeColor("rgba(18,84,79,.22)", "rgba(198,25,19,.30)")
        );

        gradient.addColorStop(
            1,
            themeColor("rgba(18,84,79,0)", "rgba(198,25,19,0)")
        );

        ctx.beginPath();

        chartPoints.forEach((p, i) =>

            i
                ? ctx.lineTo(p.x, p.y)
                : ctx.moveTo(p.x, p.y)
        );

        ctx.lineTo(
            chartPoints.at(-1).x,
            bottom
        );

        ctx.lineTo(
            chartPoints[0].x,
            bottom
        );

        ctx.closePath();

        ctx.fillStyle = gradient;

        ctx.fill();

        ctx.beginPath();

        chartPoints.forEach((p, i) =>

            i
                ? ctx.lineTo(p.x, p.y)
                : ctx.moveTo(p.x, p.y)
        );

        ctx.strokeStyle = themeColor("#12544f", "#e23b30");

        ctx.lineWidth = 4;

        ctx.lineJoin = "round";

        ctx.stroke();
    }


    // Draw observed data points

    for (const p of chartPoints) {

        ctx.beginPath();

        ctx.arc(
            p.x,
            p.y,
            6,
            0,
            2 * Math.PI
        );

        ctx.fillStyle = themeColor("#12544f", "#f1f1f1");

        ctx.fill();
    }


    // Horizontal axis labels

    ctx.textAlign = "left";

    ctx.font = "18px sans-serif";

    ctx.fillStyle = themeColor("#625a53", "#bfbfbf");

    ctx.fillText(
        "Oldest",
        left,
        h - 6
    );

    ctx.textAlign = "right";

    ctx.fillText(
        "Newest",
        right,
        h - 6
    );
}


/* 9. Interactive chart inspection */

$("activity-chart").addEventListener(
    "pointermove",
    event => {

        if (!chartPoints.length) return;

        const canvas = $("activity-chart");

        const rect = canvas.getBoundingClientRect();

        const x =
            (event.clientX - rect.left) *
            canvas.width / rect.width;

        const p = chartPoints.reduce((a, b) =>

            Math.abs(a.x - x) < Math.abs(b.x - x)
                ? a
                : b
        );

        $("chart-note").textContent =

            timeLabel(p.run.recorded_at) +

            " UTC · " +

            number(p.run.analyzed_packets) +

            " analyzed packets";
    }
);

$("activity-chart").addEventListener(
    "pointerleave",
    () => {

        $("chart-note").textContent =
            chartDefaultNote;
    }
);


/* 10. Overview rendering */

function renderOverview(data) {

    overview = data;

    const total = data.totals;

    $("network").textContent =
        data.monitored_network + " · " +
        data.capture_interface;

    const foot = document.querySelector(".sidebar-foot");
    if (foot && data.monitored_network && data.capture_interface) {
        let context = foot.querySelector(".capture-context");
        if (!context) {
            context = element("div", null, "capture-context");
            context.append(element("small", "Monitored network"), element("strong"), element("span"));
            foot.prepend(context);
        }
        context.children[1].textContent = data.monitored_network;
        context.children[2].textContent = "Interface · " + data.capture_interface;
    }

    $("updated").textContent =
        "Updated " +
        timeLabel(data.generated_at) +
        " UTC";

    $("packet-count").textContent =
        number(total.total_packets);

    $("byte-count").textContent =
        bytes(total.total_bytes);

    $("run-count").textContent =
        number(total.total_runs);

    $("alert-count").textContent =
        number(total.total_alerts);

    $("new-count").textContent =
        number(data.status_counts.New) + " new";

    for (const level of ["High", "Medium", "Low"]) {

        $(level.toLowerCase() + "-count").textContent =
            number(data.severity_counts[level]);
    }

    renderProtocols(data);

    renderActivity(data.recent_runs);


    // Latest detection run

    const latest = $("latest-run");

    latest.replaceChildren();

    if (data.latest_run) {

        $("latest-time").textContent =
            timeLabel(data.latest_run.recorded_at) +
            " UTC";

        const summary = data.latest_run.summary;

        const grid = element(
            "div",
            null,
            "latest-grid"
        );

        for (const [label, value] of [

            ["Analyzed packets", summary.analyzed_packets],

            ["Excluded packets", summary.excluded_packets],

            ["Observed flows", summary.total_flows],

            ["Observed hosts", summary.total_hosts]

        ]) {

            const item = element(
                "div",
                null,
                "latest-stat"
            );

            item.append(
                element("small", label),
                element("strong", number(value))
            );

            grid.append(item);
        }

        if (summary.analyzed_packets === 0) {
            grid.append(element("p", summary.excluded_packets > 0
                ? "No packets were analyzed in this run. Inspect the run for excluded traffic."
                : "No packets were analyzed in this run. Earlier activity is available in Traffic history.",
                "run-note"));
        }

        latest.append(

            grid,

            detailsButton(
                "runs",
                data.latest_run.run_id
            )
        );

    } else {

        $("latest-time").textContent = "—";

        latest.append(
            element("p", "No completed detection runs yet.")
        );
    }


    // Recent detection runs

    table(
        "overview-runs",

        data.recent_runs.slice(0, 5).map(run => [

            timeLabel(run.recorded_at),

            number(run.analyzed_packets),

            number(run.total_alerts),

            detailsButton("runs", run.run_id)
        ]),

        4,

        "No detection runs recorded."
    );


    // Full detection runs page

    table(
        "run-rows",

        data.recent_runs.map(run => [

            timeLabel(run.recorded_at),

            timeLabel(run.window_start),

            timeLabel(run.window_end),

            number(run.analyzed_packets),

            number(run.total_alerts),

            detailsButton("runs", run.run_id)
        ]),

        6,

        "No detection runs recorded."
    );

    renderPackets();
}


/* 11. Packet inspection */

function endpoint(ip, port) {

    return (ip ?? "—") +

        (port === null || port === undefined

            ? ""

            : ":" + port);
}


function renderPackets() {

    if (!overview) return;

    const query =
        $("packet-search").value.toLowerCase().trim();

    const found = overview.recent_packets.filter(p =>

        [
            p.source_ip,
            p.destination_ip,
            p.source_port,
            p.destination_port,
            p.protocol,
            p.id

        ].some(v =>
            String(v ?? "").toLowerCase().includes(query)
        )
    );

    table(
        "packet-rows",

        found.map(p => [

            p.id,

            timeLabel(p.timestamp),

            endpoint(p.source_ip, p.source_port),

            endpoint(p.destination_ip, p.destination_port),

            element("span", p.protocol, "chip"),

            number(p.packet_size)
        ]),

        6,

        "No matching packets."
    );
}


/* 12. Security alert rendering */

function renderAlerts(data) {

    table(
        "alert-rows",

        data.alerts.map(a => [

            a.title,

            a.host,

            element(
                "span",
                a.severity,
                "chip " + a.severity
            ),

            a.status,

            timeLabel(a.last_recorded_at),

            detailsButton("alerts", a.alert_id)
        ]),

        6,

        "No matching security alerts."
    );
}


/* 13. Automatic database refresh */

async function refresh() {

    if (refreshing) {

        pending = true;

        return;
    }

    refreshing = true;

    $("refresh").disabled = true;

    try {

        const params = new URLSearchParams({

            severity: $("severity").value,

            status: $("status").value
        });

        const [data, alerts] = await Promise.all([

            request("/api/overview"),

            request("/api/alerts?" + params)
        ]);

        renderOverview(data);

        renderAlerts(alerts);
        window.dispatchEvent(new CustomEvent("aegis-update", {detail: data}));

        $("connection").textContent =
            "Database connected";

        $("connection").className =
            "indicator ready";

        $("error").hidden = true;

    } catch {

        $("connection").textContent =
            "Connection unavailable";

        window.dispatchEvent(new CustomEvent("aegis-update"));
        $("connection").className =
            "indicator offline";

        $("error").textContent =
            "Unable to refresh the database. Last successful values, if any, are retained.";

        $("error").hidden = false;

    } finally {

        refreshing = false;

        $("refresh").disabled = false;

        if (pending) {

            pending = false;

            refresh();
        }
    }
}


/* 14. Record inspection window */

function explainFinding(a) {
    const e = a.evidence || {};
    const seconds = (Date.parse(a.window_end) - Date.parse(a.window_start))/1000;
    const duration = seconds > 0 ? " over " + Number(seconds.toFixed(3)) + " seconds" : "";
    const metrics = [];
    function metric(label, key, threshold, unit="") {
        const show = v => !Number.isFinite(v) ? "—" : unit==="%" ?
            (v*100).toLocaleString("en-US",{maximumFractionDigits:4})+"%" :
            v.toLocaleString("en-US",{maximumFractionDigits:6})+unit;
        metrics.push([label, show(e[key]), show(e[threshold])]);
    }
    let observation, advice;
    switch(a.rule_id) {
    case "HOST_PACKET_SPIKE":
        metric("Host packets (review above)","current","limit");
        metric("Active intervals","active","min_active");
        metric("Active UTC dates","days","min_days");
        metric("Seconds analysed","current_seconds","min_seconds"," s");
        observation = "AEGIS counted "+metrics[0][1]+" packets"+duration+
            ". The usual active interval had a median of "+(e.median ?? "unknown")+
            " packets (MAD "+(e.mad ?? "unknown")+"). Review counts above "+metrics[0][2]+".";
        advice = "Compare peers and protocols in this window with previous active periods. Check for scheduled transfers before escalating.";
        break;
    case "HIGH_TCP_SYN_ACTIVITY":
        metric("Initial SYN packets","syn_packets","minimum_packets");
        metric("Average rate","syn_packets_per_second","rate_threshold","/s");
        observation = "AEGIS recorded "+metrics[0][1]+" initial TCP SYN packets"+duration+" at an average of "+metrics[1][1]+".";
        advice = "Compare connection attempts with the host’s usual activity and check the destination services in Captured packets.";
        break;
    case "TCP_VERTICAL_SCAN":
        metric("Distinct ports","unique_ports","threshold");
        observation = "Initial SYN packets targeted "+metrics[0][1]+" ports on "+(e.destination_ip || "one host")+".";
        advice = "Check whether an approved service inventory was running and review the destination ports.";
        break;
    case "TCP_HORIZONTAL_SCAN":
        metric("Distinct hosts","unique_hosts","threshold");
        observation = "Initial SYN packets targeted port "+(e.destination_port ?? "unknown")+" on "+metrics[0][1]+" hosts.";
        advice = "Check which hosts normally use this service and whether the activity was scheduled.";
        break;
    case "HIGH_TRAFFIC_VOLUME":
        metric("Packets","packet_count","minimum_packets");
        metric("Packet rate","packets_per_second","packet_rate_threshold","/s");
        metric("Bit rate","bits_per_second","bit_rate_threshold"," bit/s");
        observation = "AEGIS recorded "+metrics[0][1]+" packets ("+a.subject+")"+duration+". The rule checks the packet minimum and either rate threshold.";
        advice = "Compare traffic with scheduled backups, downloads and the usual volume for this host.";
        break;
    case "HIGH_TCP_RESET_ACTIVITY":
        metric("TCP resets","rst_packets","minimum_resets");
        metric("Reset share","rst_share","ratio_threshold","%");
        observation = "TCP resets accounted for "+metrics[1][1]+" of sent packets ("+metrics[0][1]+" resets).";
        advice = "Review service availability and connection errors around this time.";
        break;
    case "HIGH_ONE_WAY_FLOW_RATIO":
        metric("Total flows","total_flows","minimum_flows");
        metric("One-way share","one_way_ratio","ratio_threshold","%");
        observation = "AEGIS saw traffic in only one direction for "+metrics[1][1]+" of "+metrics[0][1]+" flows.";
        advice = "Check whether the capture interface could see replies and whether one-way traffic was expected.";
        break;
    default:
        observation = a.description || "Review the recorded evidence.";
        advice = "Compare this finding with the host’s expected behaviour.";
    }
    if (metrics.some(row=>row[1]==="—")) observation = "Some measurements are unavailable. Check the original evidence.";
    return {metrics, observation, advice};
}

function renderFinding(a) {
    const root = element("article",null,"finding");
    const {metrics, observation, advice} = explainFinding(a);
    const badges = element("div",null,"finding-meta");
    badges.append(element("span",a.severity,"chip "+a.severity), element("span",a.status),
        element("span",a.host+" · "+a.host_scope));
    root.append(badges,element("h3",a.title),element("p",observation));
    if (metrics.length) {
        const grid = element("div",null,"finding-grid");
        for (const row of [["Measurement","Observed","Threshold"],...metrics]) {
            const line = element("div");
            for (const cell of row) line.append(element("span",cell));
            grid.append(line);
        }
        root.append(grid);
    }
    root.append(element("h4","What to check"),element("p",advice),
        element("h4","Timeline · UTC"));
    for (const [name,key] of [["Window start","window_start"],["Window end","window_end"],
        ["First recorded","first_recorded_at"],["Last recorded","last_recorded_at"]]) {
        const row = element("div",null,"finding-time");
        row.append(element("span",name),element("time",timeLabel(a[key])));
        root.append(row);
    }
    const raw = element("details");
    raw.append(element("summary","View original JSON"),element("pre",JSON.stringify(a,null,2)));
    root.append(raw);
    $("detail-body").replaceChildren(root);
}

async function inspect(type, id) {
    $("details").scrollTop = 0;

    const token = ++detailRequest;

    $("detail-title").textContent =

        type === "runs"

            ? "Detection run"

            : "Security alert";

    $("detail-body").textContent = "Loading…";

    if (!$("details").open) {

        $("details").showModal();
    }

    try {

        const data = await request(
            "/api/" +
            type +
            "/" +
            encodeURIComponent(id)
        );

        if (token === detailRequest) {

            if (type === "alerts") renderFinding(data);
            else $("detail-body").replaceChildren(element("pre",JSON.stringify(data, null, 2)));
        }

    } catch {

        if (token === detailRequest) {

            $("detail-body").textContent =
                "Unable to load this record.";
        }
    }
}


/* 15. Dashboard navigation */

document.querySelectorAll("[data-view]").forEach(button => {

    button.addEventListener("click", () => {

        const view = button.dataset.view;

        const labels = {

            overview: "Overview",

            packets: "Captured packets",

            alerts: "Security alerts",

            history: "Traffic history",
            runs: "Detection runs"
        };

        $("page-label").textContent = labels[view];

        document.querySelectorAll(".view").forEach(panel => {

            panel.hidden = panel.id !== view;
        });

        document.querySelectorAll(".navigation button").forEach(nav => {

            if (nav.dataset.view === view) {

                nav.setAttribute("aria-current", "page");

            } else {

                nav.removeAttribute("aria-current");
            }
        });
    });
});


/* 16. Interactive controls */

$("close-details").addEventListener("click", () => {

    detailRequest++;

    $("details").close();
});

$("packet-search").addEventListener(
    "input",
    renderPackets
);

$("refresh").addEventListener(
    "click",
    refresh
);

$("severity").addEventListener(
    "change",
    refresh
);

$("status").addEventListener(
    "change",
    refresh
);


/* 17. Start dashboard */



// Dashboard theme switching

function applyTheme(midnight, save = true) {

    const root = document.documentElement;

    if (midnight) {

        root.dataset.theme = "midnight";

    } else {

        delete root.dataset.theme;
    }

    $("theme-toggle").setAttribute(
        "aria-checked",
        String(midnight)
    );

    $("theme-toggle").title = midnight

        ? "Switch to light theme"

        : "Switch to midnight theme";


    // Store the selected appearance in the browser

    if (save) {

        try {

            localStorage.setItem(

                "network-monitor-theme",

                midnight ? "midnight" : "teal"
            );

        } catch {}
    }


    // Refresh chart colours without changing the data

    if (overview) {

        renderProtocols(overview);

        renderActivity(overview.recent_runs);
    }
}


// Restore the saved theme

let savedTheme = "teal";

try {

    savedTheme = localStorage.getItem(
        "network-monitor-theme"
    ) || "teal";

} catch {}


applyTheme(
    savedTheme === "midnight",
    false
);


// Theme switching event


function switchTheme() {
    changeSurface(() => applyTheme(document.documentElement.dataset.theme !== "midnight"));
}

$("theme-toggle").addEventListener("click", switchTheme);



// Start dashboard updates

refresh();

setInterval(refresh, 5000);

// Crossfade the surfaces and let the browser interpolate the control positions.
function changeSurface(update) {
    if (!document.startViewTransition || matchMedia('(prefers-reduced-motion: reduce)').matches) {
        update();
        return;
    }
    const transition = document.startViewTransition(update);
    transition.ready.catch(() => {}); // A second tap can skip the preceding animation.
}

// Optional material preference, independent of dark mode.
(() => {
    const actions = document.querySelector(".topbar-actions");
    if (!actions || document.getElementById("material-picker")) return;
    const tray = document.createElement("div");
    tray.id = "material-picker";
    tray.setAttribute("role","group");
    tray.setAttribute("aria-label","Dashboard material");
    const key = "aegis-material-v1";
    function set(value) {
        document.documentElement.dataset.material = value;
        const icon = document.getElementById("aegis-icon");
        if (icon) icon.href = value === "soft" ? "/static/aegis-teal.svg" : "/static/aegis-red.svg";
        for (const btn of tray.children)
            btn.setAttribute("aria-pressed",String(value===btn.value));
    }
    for(const name of ["Glass","Soft"]) {
        const btn = document.createElement("button");
        btn.type="button";
        btn.textContent=name;
        btn.value=name.toLowerCase();
        btn.addEventListener("click",()=>{
            if (document.documentElement.dataset.material !== btn.value) changeSurface(() => set(btn.value));
            try {localStorage.setItem(key,btn.value);} catch {}
        });
        tray.append(btn);
    }
    actions.prepend(tray);
    let initial="glass";
    try {if(localStorage.getItem(key)==="soft") initial="soft";} catch {}
    set(initial);
})();

// Quick clicks and keyboard activation get the same release as a held button.
document.addEventListener("click",event=>{
    const button=event.target.closest?.(".shell button:enabled");
    if(!button || !button.animate || button.matches(".hist-bar,#noesis,[data-view]") ||
       matchMedia("(prefers-reduced-motion: reduce)").matches) return;
    const knob=button.querySelector(".switch-knob");
    const node=knob || button;
    const frames=knob ? ["1 1","1.22 .88",".93 1.06","1 1"] :
        button.closest("#material-picker") ? ["1",".92","1.035","1"] : ["1",".953","1.018","1"];
    node.getAnimations().filter(a=>a.id==="aegis-press").forEach(a=>a.cancel());
    node.animate(frames.map((scale,i)=>({scale,offset:[0,.19,.64,1][i],easing:"ease-in-out"})),
       {id:"aegis-press",duration:knob?470:330});
},true);
