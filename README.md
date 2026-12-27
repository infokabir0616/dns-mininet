# DNS and Mininet
The resolver supports A, NS, CNAME, MX and TXT queries. The topology uses Linux bridges and routed subnets to simulate a DNS network.

Use the SCCM5310 Linux lab environment with Mininet, termcolor and the course DNS testbed. Place topo.py and resolver.py in the lab project root beside dns_model.py and the testbed directory. Run `python3 resolver.py --help` for query options. Launch `python3 topo.py` with Mininet privileges to open its CLI.

This repository contains the two project source files. The course framework and zone files are separate dependencies.
