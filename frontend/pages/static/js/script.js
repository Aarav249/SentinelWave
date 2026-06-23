const threatCount =
    document.getElementById("threat-count");

const packetCount =
    document.getElementById("packet-count");

const blockedCount =
    document.getElementById("blocked-count");

const activeCount =
    document.getElementById("active-count");

async function loadDashboardMetrics(){

    try{

        const response =
            await fetch(
                '/api/dashboard-metrics'
            );

        const data =
            await response.json();

        threatCount.textContent =
            data.devices;

        packetCount.textContent =
            data.suspicious_devices;

        blockedCount.textContent =
            data.active_alerts;

        activeCount.textContent =
            data.active_alerts;

    }

    catch(error){

        console.log(
            "Metrics load failed:",
            error
        );
    }
}

loadDashboardMetrics();

setInterval(
    loadDashboardMetrics,
    5000
);
const liveClock = document.getElementById("live-clock");
function updateClock(){

    const now = new Date();

    liveClock.textContent =
        now.toLocaleTimeString();
}


setInterval(() => {

    updateClock();

}, 1000);

const alertsHistoryBody =
    document.getElementById("alerts-history-body");

const severityFilter =
    document.getElementById("severity-filter");
const alertSearch =
    document.getElementById("alert-search");
const prevPageBtn =
    document.getElementById("prev-page");

const nextPageBtn =
    document.getElementById("next-page");

const pageNumber =
    document.getElementById("page-number");

let currentPage = 1;

const alertsPerPage = 5;
async function loadAlertHistory(){

    if(!alertsHistoryBody){
        return;
    }

    try{

        const response =
            await fetch('/api/alerts');

        const alerts =
            await response.json();

        alertsHistoryBody.innerHTML = "";

        const startIndex =
    (currentPage - 1) * alertsPerPage;

const endIndex =
    startIndex + alertsPerPage;

const filteredAlerts =
    alerts.filter(alert => {

        if(
            severityFilter &&
            severityFilter.value !== "all" &&
            alert.level !== severityFilter.value
        ){
            return false;
        }

        if(
            alertSearch &&
            !alert.title.toLowerCase().includes(
                alertSearch.value.toLowerCase()
            ) &&
            !alert.message.toLowerCase().includes(
                alertSearch.value.toLowerCase()
            )
        ){
            return false;
        }

        return true;
    });

const paginatedAlerts =
    filteredAlerts.slice(startIndex, endIndex);

pageNumber.textContent =
    `Page ${currentPage}`;

paginatedAlerts.forEach(alert => {

    if(
        severityFilter &&
        severityFilter.value !== "all" &&
        alert.level !== severityFilter.value
    ){
        return;
    }

    if(
        alertSearch &&
        !alert.title.toLowerCase().includes(
            alertSearch.value.toLowerCase()
        ) &&
        !alert.message.toLowerCase().includes(
            alertSearch.value.toLowerCase()
        )
    ){
        return;
    }

    const row =
        document.createElement("tr");

            let badgeClass = "";

if(alert.level === "critical"){
    badgeClass = "critical-badge";
}

else if(alert.level === "warning"){
    badgeClass = "warning-badge";
}

else if(alert.level === "safe"){
    badgeClass = "safe-badge";
}

else{
    badgeClass = "info-badge";
}

row.innerHTML = `

    <td>${alert.id}</td>

    <td>${alert.title}</td>

    <td>${alert.message}</td>

    <td>
        <span class="severity-badge ${badgeClass}">
            ${alert.level}
        </span>
    </td>

    <td>${alert.created_at}</td>
`;
            alertsHistoryBody.appendChild(row);
        });

    }

    catch(error){

        console.log(
            "Error loading alerts:",
            error
        );
    }
}

loadAlertHistory();
if(severityFilter){

    severityFilter.addEventListener(
        "change",
        loadAlertHistory
    );
}
if(alertSearch){

    alertSearch.addEventListener(
        "input",
        loadAlertHistory
    );
}
if(prevPageBtn){

    prevPageBtn.addEventListener(
        "click",
        () => {

            if(currentPage > 1){

                currentPage--;

                loadAlertHistory();
            }
        }
    );
}

if(nextPageBtn){

    nextPageBtn.addEventListener(
        "click",
        () => {

            currentPage++;

            loadAlertHistory();
        }
    );
}
const liveNetworkBody =
    document.getElementById("live-network-body");

async function loadNetworkDevices(){

    if(!liveNetworkBody){
        return;
    }

    try{

        const response =
            await fetch('/api/network-scan');

        const devices =
            await response.json();

        liveNetworkBody.innerHTML = "";

        devices.forEach(device => {

            const row =
                document.createElement("tr");
            row.style.cursor = "pointer";

row.addEventListener(
    "click",
    () => scanDevicePorts(device.ip)
);

            row.innerHTML = `

                <td>${device.ip}</td>

                <td>${device.mac}</td>

                <td>${device.vendor}</td>

<td class="${device.risk}">
    ${device.risk.toUpperCase()}
</td>

<td>${device.analysis}</td>
            `;

            liveNetworkBody.appendChild(row);
        });

    }

    catch(error){

        console.log(
            "Network scan failed:",
            error
        );
    }
}

loadNetworkDevices();
const portscanResults =
    document.getElementById("portscan-results");

async function scanDevicePorts(targetIp){

    if(!portscanResults){
        return;
    }

    portscanResults.innerHTML = `
        <p>Scanning ${targetIp}...</p>
    `;

    try{

        const response =
            await fetch(
                `/api/port-scan/${targetIp}`
            );

        const data =
            await response.json();

        if(
            !data.open_ports ||
            data.open_ports.length === 0
        ){

            portscanResults.innerHTML = `

                <p>
                    No common open ports detected.
                </p>
            `;

            return;
        }

        let openPorts = 0;

let target = "-";

let status = "-";
        let html = `

            <table class="network-table">

                <thead>

                    <tr>
                        <th>Port</th>
                        <th>Service</th>
                        <th>Risk</th>
                        <th>Analysis</th>
                    </tr>

                </thead>

                <tbody>
        `;

        data.open_ports.forEach(port => {

            html += `

                <tr>

                    <td>${port.port}</td>

                    <td>${port.service}</td>

                    <td class="${port.risk}">
                        ${port.risk.toUpperCase()}
                    </td>

                    <td>${port.warning || "No immediate concerns"}</td>

                </tr>
            `;
        });

        html += `
                </tbody>

            </table>
        `;

        portscanResults.innerHTML = html;

    }

    catch(error){

        portscanResults.innerHTML = `

            <p>
                Port scan failed.
            </p>
        `;
    }
}
const liveAlertsFeed =
    document.getElementById("live-alerts-feed");

async function loadLiveAlerts(){

    if(!liveAlertsFeed){
        return;
    }

    try{

        const response =
            await fetch('/api/alerts');

        const alerts =
            await response.json();
        alerts.sort((a, b) => {

    const priority = {

        critical: 3,
        warning: 2,
        info: 1,
        safe: 0
    };

    return (
        priority[b.level] -
        priority[a.level]
    );
});

        liveAlertsFeed.innerHTML = "";

        alerts.slice(0, 3).forEach(alert => {

            const alertCard =
                document.createElement("div");

            alertCard.classList.add(
                "alert-card"
            );

            alertCard.classList.add(
                alert.level
            );

            alertCard.innerHTML = `

                <div class="alert-left">

                    <span class="alert-dot"></span>

                </div>

                <div class="alert-content">

                    <h4>${alert.title}</h4>

                    <p>${alert.message}</p>

                </div>

                <div class="alert-time">

                    ${alert.created_at}

                </div>
            `;

            liveAlertsFeed.appendChild(
                alertCard
            );
        });

    }

    catch(error){

        console.log(
            "Failed loading live alerts:",
            error
        );
    }
}

loadLiveAlerts();

setInterval(
    loadLiveAlerts,
    5000
);

const summaryDevices =
    document.getElementById(
        "summary-devices"
    );

const summarySuspicious =
    document.getElementById(
        "summary-suspicious"
    );

const summaryCritical =
    document.getElementById(
        "summary-critical"
    );

const summaryExposure =
    document.getElementById(
        "summary-exposure"
    );

const summarySafe =
    document.getElementById(
        "summary-safe"
    );

const summaryAlerts =
    document.getElementById(
        "summary-alerts"
    );

const scanButton = document.getElementById("scan-btn");
const scanResults = document.getElementById("scan-results");

if (scanButton) {

    scanButton.addEventListener("click", async () => {

        const target = document
            .getElementById("scan-target")
            .value;
        const scanType = document
            .getElementById("scan-type")
            .value;

        if (!target) {

            alert("Enter a target");

            return;
        }

        scanResults.innerHTML = `
            <p>Running scan...</p>
        `;

        try {

            const response = await fetch("/api/nmap-scan", {

                method: "POST",

                headers: {
                    "Content-Type": "application/json"
                },

                body: JSON.stringify({
                    target: target,
                    scan_type: scanType
                })
            });

            const data = await response.json();

            if (!data.success) {

                scanResults.innerHTML = `
                    <p>${data.error}</p>
                `;

                return;
            }

            renderScanResults(data.results);

        } catch (error) {

            scanResults.innerHTML = `
                <p>Scan failed</p>
            `;
        }
    });
}


function renderScanResults(results) {

    let target = "-";

    let status = "-";

    let openPorts = 0;

    let html = "";
    html += `
    <table class="scan-table">

        <thead>

            <tr>
                <th>Port</th>
                <th>State</th>
                <th>Service</th>
                <th>Product</th>
                <th>Version</th>
            </tr>

        </thead>

        <tbody>
`;

    results.forEach(host => {
        target = host.host;

        status = host.state;

        html += `
            <div class="scan-host-card">

                <h3>${host.host}</h3>

                <p class="host-status">
    Host Status:
    <span>${host.state}</span>
</p>
        `;

        host.protocols.forEach(protocol => {

    protocol.ports.forEach(port => {
        if (port.state === "open") {

            openPorts++;
        }

        html += `
        <tr>

            <td>${port.port}</td>

            <td>
                <span class="
                    port-state
                    ${port.state === 'open'
                        ? 'open-state'
                        : 'closed-state'}
                ">
                    ${port.state}
                </span>
            </td>

            <td>${port.service || "unknown"}</td>

            <td>${port.product || "-"}</td>

            <td>${port.version || "-"}</td>

        </tr>
        `;
    });
});


    });

    html += `
        </tbody>
    </table>
    `;

    document.getElementById(
    "summary-target"
).textContent = target;

document.getElementById(
    "summary-status"
).textContent = status;

document.getElementById(
    "summary-open-ports"
).textContent = openPorts;

    scanResults.innerHTML = html;
}
const discoverButton = document.getElementById("discover-btn");
const discoveryResults = document.getElementById("discovery-results");

if (discoverButton) {

    discoverButton.addEventListener("click", async () => {

        const network = document
            .getElementById("network-range")
            .value;

        if (!network) {

            alert("Enter a network range");

            return;
        }

        discoveryResults.innerHTML = `
            <p>Discovering hosts...</p>
        `;

        try {

            const response = await fetch(
                "/api/discover-hosts",
                {
                    method: "POST",

                    headers: {
                        "Content-Type": "application/json"
                    },

                    body: JSON.stringify({
                        network: network
                    })
                }
            );

            const data = await response.json();

            if (!data.success) {

                discoveryResults.innerHTML = `
                    <p>${data.error}</p>
                `;

                return;
            }

            renderDiscoveredHosts(
                data.hosts
            );

        } catch (error) {

            discoveryResults.innerHTML = `
                <p>Discovery failed</p>
            `;
        }
    });
}


function renderDiscoveredHosts(hosts) {

    let html = "";

    hosts.forEach(host => {

        html += `

            <button
    class="host-card"
    onclick="selectHost('${host.ip}')"
>

    <strong>${host.ip}</strong>

    <span>
        ${host.status}
    </span>

</button>

        `;
    });

    discoveryResults.innerHTML = html;
}
function selectHost(ip) {

    const targetInput =
        document.getElementById(
            "scan-target"
        );

    const scanButton =
        document.getElementById(
            "scan-btn"
        );

    if (targetInput) {

        targetInput.value = ip;

        targetInput.focus();
    }

    if (scanButton) {

        scanButton.click();
    }
}