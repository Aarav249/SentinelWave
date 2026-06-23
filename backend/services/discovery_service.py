import nmap


def discover_hosts(network):

    scanner = nmap.PortScanner()

    scanner.scan(
        hosts=network,
        arguments="-sn"
    )

    hosts = []

    for host in scanner.all_hosts():

        hosts.append({
            "ip": host,
            "status": scanner[host].state()
        })

    return hosts