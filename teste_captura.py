from scapy.all import sniff, get_if_list

interfaces = get_if_list()
loopback = None
for iface in interfaces:
    if "Loopback" in iface:
        loopback = iface
        break

print(f"Interface de loopback encontrada: {loopback}")

def exibir(pacote):
    print(pacote.summary())

print("Capturando pacotes no loopback... (Ctrl+C para parar)")
sniff(iface=loopback, prn=exibir, store=False)