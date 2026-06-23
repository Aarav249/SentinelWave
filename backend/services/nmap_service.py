import nmap


def run_nmap_scan(target, scan_type="fast"):

    scanner = nmap.PortScanner()

    scan_arguments = {

        "fast": "-T4 -F",

        "service": "-sV -T4",

        "full": "-p- -T4"
    }

    selected_arguments = scan_arguments.get(
        scan_type,
        "-T4 -F"
    )

    scanner.scan(
        hosts=target,
        arguments=selected_arguments
    )

    results = []

    for host in scanner.all_hosts():

        host_data = {
            "host": host,
            "state": scanner[host].state(),
            "protocols": []
        }

        for protocol in scanner[host].all_protocols():

            protocol_data = {
                "protocol": protocol,
                "ports": []
            }

            ports = scanner[host][protocol].keys()

            for port in ports:

                service = scanner[host][protocol][port]

                protocol_data["ports"].append({

                    "port": port,

                    "state": service.get("state"),

                    "service": service.get("name"),

                    "product": service.get("product", ""),

                    "version": service.get("version", "")
                })

            host_data["protocols"].append(protocol_data)

        results.append(host_data)

    return results