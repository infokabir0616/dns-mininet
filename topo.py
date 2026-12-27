import os

import termcolor as T
from mininet.cli import CLI
from mininet.link import TCLink
from mininet.log import setLogLevel
from mininet.net import Mininet
from mininet.node import Node
from mininet.nodelib import LinuxBridge
from mininet.topo import Topo

setLogLevel('info')


class LinuxRouter(Node):
    def config(self, **params):
        super().config(**params)
        if 'routes' in params:
            for (ip, gateway) in params['routes']:
                self.cmd('ip route add {} via {}'.format(ip, gateway))
        self.cmd('sysctl net.ipv4.ip_forward=1')

    def terminate(self):
        self.cmd('sysctl net.ipv4.ip_forward=0')
        super().terminate()


class DNSServer(Node):
    def __init__(self, name, **kwargs):
        kwargs['inNamespace'] = True
        super().__init__(name, **kwargs)

    def log(self, s, col="magenta"):
        print(T.colored(s, col))

    def config(self, mac=None, ip=None, defaultRoute=None, lo='up', **params):
        result = super().config(mac=mac, ip=ip,
                                defaultRoute=defaultRoute, lo=lo, **params)
        self.cmd('sysctl net.ipv4.ip_forward=1')
        self.log("Starting DNS server %s" % self.name)
        
        self.log("named -4 -f -g -c testbed/named.conf.%s -L testbed/logs/named-%s.log" %
                 (self.name, self.name))
        self.cmd("named -4 -c testbed/named.conf.%s -L testbed/logs/named-%s.log" %
                 (self.name, self.name), shell=False)
        
        return result

    def terminate(self):
        self.cmd('sysctl net.ipv4.ip_forward=0')
        self.cmd("kill -9 $(cat testbed/logs/%s.pid)" % self.name)
        super().terminate()


class DNSTopology(Topo):
    def build(self):
        client = self.addHost('host', ip='192.168.0.2/24',
                              defaultRoute='via 192.168.0.1')
        router1 = self.addHost(
            'router1', cls=LinuxRouter, ip=None,
            routes=[(f'10.0.{subnet}.0/24', '172.16.32.2') for subnet in range(4)]
        )
        router2 = self.addHost(
            'router2', cls=LinuxRouter, ip=None,
            routes=[('192.168.0.0/24', '172.16.32.1')]
        )

        servers = {
            'root': (0, 2),
            'tld': (1, 3),
            'auth': (2, 4),
            'lossy': (3, 5),
        }
        dns_hosts = {}
        for name, (subnet, _switch) in servers.items():
            dns_hosts[name] = self.addHost(
                name, cls=DNSServer,
                ip=f'10.0.{subnet}.2/24',
                defaultRoute=f'via 10.0.{subnet}.1'
            )

        switches = {number: self.addSwitch(f's{number}') for number in range(1, 6)}

        self.addLink(client, switches[1])
        self.addLink(router1, switches[1], params1={'ip': '192.168.0.1/24'})
        self.addLink(router1, router2,
                     params1={'ip': '172.16.32.1/16'},
                     params2={'ip': '172.16.32.2/16'})


        for name in ('tld', 'auth', 'lossy', 'root'):
            subnet, switch_number = servers[name]
            link_options = {'delay': '100ms', 'loss': 10} if name == 'lossy' else {}
            self.addLink(router2, switches[switch_number],
                         params1={'ip': f'10.0.{subnet}.1/24'}, **link_options)
            self.addLink(dns_hosts[name], switches[switch_number])

topos = {'dnsTopology': (lambda: DNSTopology())}


def main():
    os.makedirs('testbed/logs', exist_ok=True)
    net = Mininet(topo=DNSTopology(), switch=LinuxBridge,
                  controller=None, link=TCLink)
    net.start()
    CLI(net)
    net.stop()


if __name__ == "__main__":
    main()
