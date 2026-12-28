# Network map examples

Read this before you draw a map. The rules for every map are in "Network maps" in `../SKILL.md`.

### (a) Physical and logical map: WAN links, router, bridges, ports, radios
Source: `ubus call network.interface dump` (WAN links and lan bridge), `uci show network` (bridge ports), `wifi status` (radios).
```mermaid
flowchart LR
  classDef inferred stroke-dasharray: 5 5,stroke:#888,color:#888;
  isp1["WAN: wan 198.51.100.7"] --> r["router1"]
  r --> br["br-lan 192.0.2.1/24"]
  br --- p1["lan1"]
  br --- p2["lan2"]
  br --- radio0["radio0 2.4 GHz"]
  br --- radio1["radio1 5 GHz"]
  p1 -.-> sw["switch (inferred)"]:::inferred
```

### (b) VLAN map: ports, VLAN membership, the SSID on each VLAN
Source: `uci show network` (bridge-vlan sections, tagged and untagged ports), `uci show wireless` (the network each SSID is attached to).
```mermaid
flowchart LR
  classDef inferred stroke-dasharray: 5 5,stroke:#888,color:#888;
  subgraph v10["VLAN 10 lan"]
    p1["lan1 untagged"]
    s1["SSID: newton-test-wifi"]
  end
  subgraph v30["VLAN 30 guest"]
    p3["lan3 untagged"]
    s3["SSID: newton-test-guest"]
  end
  trunk["lan4 tagged 10,30"] --- v10
  trunk --- v30
  ap["access point (inferred)"]:::inferred -.-> trunk
```

### (c) Zone and firewall diagram: which zones may reach which
Source: `uci show firewall` (zones, forwardings, rules). An arrow means a forwarding or an ACCEPT rule you read; no arrow
means no allow you read, which is not proof of a block unless the zone default is REJECT or DROP (say which default you read).
```mermaid
flowchart LR
  classDef inferred stroke-dasharray: 5 5,stroke:#888,color:#888;
  lan["zone lan"] -->|"forwarding"| wan["zone wan"]
  guest["zone guest"] -->|"forwarding"| wan
  iot["zone iot"] -.->|"no forwarding read (inferred block)"| lan
  wan -->|"redirect tcp 443 to 192.0.2.50"| lan
```
