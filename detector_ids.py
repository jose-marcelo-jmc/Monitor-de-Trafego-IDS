from collections import defaultdict, deque
import argparse
import ctypes
import logging
from logging.handlers import RotatingFileHandler
import sys
import time
from scapy.all import ICMP, IP, TCP, get_if_list, sniff


JANELA_TEMPO = 5.0
LIMITE_PORTAS = 10
LIMITE_SYN = 20
LIMITE_ICMP = 15
COOLDOWN = 10.0
CAMINHO_LOG_PADRAO = "alertas_ids.log"
TAMANHO_MAX_LOG_BYTES = 1_048_576  # 1 MB por arquivo de log
QTD_BACKUPS_LOG = 3
INTERVALO_LIMPEZA = 10.0
IPS_PERMITIDOS: set[str] = set()


def verificar_privilegios_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def configurar_logger(
    arquivo_log: str,
    max_bytes: int = TAMANHO_MAX_LOG_BYTES,
    backup_count: int = QTD_BACKUPS_LOG,
) -> logging.Logger:
    logger = logging.getLogger("ids_windows")
    logger.setLevel(logging.INFO)
    logger.propagate = False
    logger.handlers.clear()

    formatter = logging.Formatter("%(asctime)s - %(message)s")

    file_handler = RotatingFileHandler(
        arquivo_log,
        maxBytes=max_bytes,
        backupCount=backup_count,
        encoding="utf-8",
    )
    file_handler.setFormatter(formatter)

    stream_handler = logging.StreamHandler()
    stream_handler.setFormatter(formatter)

    logger.addHandler(file_handler)
    logger.addHandler(stream_handler)
    return logger


def buscar_interfaces_loopback(interfaces: list[str]) -> list[str]:
    candidatas: list[str] = []
    for iface in interfaces:
        nome = iface.lower()
        if "loopback" in nome or "npf_loopback" in nome:
            candidatas.append(iface)
    return candidatas


def selecionar_interface_windows(interfaces: list[str], iface_arg: str | None) -> str | None:
    if iface_arg:
        return iface_arg
    candidatas = buscar_interfaces_loopback(interfaces)
    if candidatas:
        return candidatas[0]
    return None


def limpar_antigos_timestamps(dq: deque[float], agora: float, janela: float) -> None:
    while dq and (agora - dq[0]) > janela:
        dq.popleft()


def limpar_antigos_portas(
    dq: deque[tuple[float, int]], agora: float, janela: float
) -> None:
    while dq and (agora - dq[0][0]) > janela:
        dq.popleft()


def is_syn_only(pacote_tcp: TCP) -> bool:
    flags = pacote_tcp.flags
    return bool(flags.S) and not any(
        (flags.A, flags.R, flags.F, flags.P, flags.U)
    )


class DetectorIDSWindows:
    def __init__(
        self,
        logger: logging.Logger,
        janela_tempo: float = JANELA_TEMPO,
        limite_portas: int = LIMITE_PORTAS,
        limite_syn: int = LIMITE_SYN,
        limite_icmp: int = LIMITE_ICMP,
        cooldown: float = COOLDOWN,
        intervalo_limpeza: float = INTERVALO_LIMPEZA,
        allowlist_ips: set[str] | None = None,
    ) -> None:
        self.logger = logger
        self.janela_tempo = janela_tempo
        self.limite_portas = limite_portas
        self.limite_syn = limite_syn
        self.limite_icmp = limite_icmp
        self.cooldown = cooldown
        self.intervalo_limpeza = intervalo_limpeza
        self.allowlist_ips = allowlist_ips or set()

        self.historico_portas_syn: dict[str, deque[tuple[float, int]]] = defaultdict(deque)
        self.historico_pacotes_syn: dict[str, deque[float]] = defaultdict(deque)
        self.historico_pacotes_icmp: dict[str, deque[float]] = defaultdict(deque)
        self.timestamp_ultimo_alerta: dict[tuple[str, str], float] = {}
        self.ultima_limpeza: float | None = None
        self.timestamp_referencia: float | None = None

    def obter_timestamp_seguro(self, pacote) -> float:
        ts = float(getattr(pacote, "time", 0.0) or 0.0)
        if ts <= 0.0:
            ts = time.time()
        if self.timestamp_referencia is not None:
            ts = max(ts, self.timestamp_referencia)
        self.timestamp_referencia = ts
        return ts

    def limpar_dados_inativos(self, agora: float) -> None:
        if self.ultima_limpeza is None:
            self.ultima_limpeza = agora
            return

        if (agora - self.ultima_limpeza) < self.intervalo_limpeza:
            return

        self.ultima_limpeza = agora

        ips_portas_vazios: list[str] = []
        for ip, dq_p in self.historico_portas_syn.items():
            limpar_antigos_portas(dq_p, agora, self.janela_tempo)
            if not dq_p:
                ips_portas_vazios.append(ip)
        for ip in ips_portas_vazios:
            del self.historico_portas_syn[ip]

        ips_syn_vazios: list[str] = []
        for ip, dq_s in self.historico_pacotes_syn.items():
            limpar_antigos_timestamps(dq_s, agora, self.janela_tempo)
            if not dq_s:
                ips_syn_vazios.append(ip)
        for ip in ips_syn_vazios:
            del self.historico_pacotes_syn[ip]

        ips_icmp_vazios: list[str] = []
        for ip, dq_i in self.historico_pacotes_icmp.items():
            limpar_antigos_timestamps(dq_i, agora, self.janela_tempo)
            if not dq_i:
                ips_icmp_vazios.append(ip)
        for ip in ips_icmp_vazios:
            del self.historico_pacotes_icmp[ip]

        cooldowns_expirados = [
            chave
            for chave, ts in self.timestamp_ultimo_alerta.items()
            if (agora - ts) > self.cooldown
        ]
        for chave in cooldowns_expirados:
            del self.timestamp_ultimo_alerta[chave]

    def emitir_alerta(
        self, tipo_alerta: str, ip_origem: str, detalhes: str, agora: float
    ) -> None:
        chave = (tipo_alerta, ip_origem)
        ultimo_ts = self.timestamp_ultimo_alerta.get(chave)
        if ultimo_ts is None or (agora - ultimo_ts) > self.cooldown:
            mensagem = f"[ALERTA] Possível {tipo_alerta} de {ip_origem} ({detalhes})"
            self.logger.info(mensagem)
            self.timestamp_ultimo_alerta[chave] = agora

    def processar_pacote(self, pacote) -> None:
        if not pacote.haslayer(IP):
            return

        ip_origem = pacote[IP].src
        ip_destino = pacote[IP].dst
        if ip_origem in self.allowlist_ips:
            return

        agora = self.obter_timestamp_seguro(pacote)
        self.limpar_dados_inativos(agora)

        if pacote.haslayer(TCP):
            tcp_layer = pacote[TCP]
            porta_destino = int(tcp_layer.dport)

            if is_syn_only(tcp_layer):
                dq_portas = self.historico_portas_syn[ip_origem]
                dq_portas.append((agora, porta_destino))
                limpar_antigos_portas(dq_portas, agora, self.janela_tempo)
                portas_unicas = {porta for _, porta in dq_portas}
                if len(portas_unicas) > self.limite_portas:
                    self.emitir_alerta(
                        tipo_alerta="PORT SCAN",
                        ip_origem=ip_origem,
                        detalhes=(
                            f"{len(portas_unicas)} portas SYN em {self.janela_tempo}s "
                            f"-> destino {ip_destino}"
                        ),
                        agora=agora,
                    )

                dq_syn = self.historico_pacotes_syn[ip_origem]
                dq_syn.append(agora)
                limpar_antigos_timestamps(dq_syn, agora, self.janela_tempo)
                if len(dq_syn) > self.limite_syn:
                    self.emitir_alerta(
                        tipo_alerta="SYN FLOOD",
                        ip_origem=ip_origem,
                        detalhes=(
                            f"{len(dq_syn)} SYNs em {self.janela_tempo}s "
                            f"-> destino {ip_destino}:{porta_destino}"
                        ),
                        agora=agora,
                    )

        if pacote.haslayer(ICMP):
            dq_icmp = self.historico_pacotes_icmp[ip_origem]
            dq_icmp.append(agora)
            limpar_antigos_timestamps(dq_icmp, agora, self.janela_tempo)
            if len(dq_icmp) > self.limite_icmp:
                self.emitir_alerta(
                    tipo_alerta="ICMP FLOOD",
                    ip_origem=ip_origem,
                    detalhes=(
                        f"{len(dq_icmp)} pings em {self.janela_tempo}s "
                        f"-> destino {ip_destino}"
                    ),
                    agora=agora,
                )


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="IDS simples em rede para Windows usando Scapy e Npcap."
    )
    parser.add_argument(
        "--iface",
        type=str,
        default=None,
        help="Interface de rede no Windows (padrao: auto-detectar Loopback / NPF_Loopback).",
    )
    parser.add_argument(
        "--log",
        type=str,
        default=CAMINHO_LOG_PADRAO,
        help=f"Caminho do arquivo de log (padrao: {CAMINHO_LOG_PADRAO}).",
    )
    parser.add_argument(
        "--janela",
        type=float,
        default=JANELA_TEMPO,
        help=f"Janela de tempo em segundos (padrao: {JANELA_TEMPO}).",
    )
    parser.add_argument(
        "--limite-portas",
        type=int,
        default=LIMITE_PORTAS,
        help=f"Limite de portas SYN unicas para Port Scan (padrao: {LIMITE_PORTAS}).",
    )
    parser.add_argument(
        "--limite-syn",
        type=int,
        default=LIMITE_SYN,
        help=f"Limite de pacotes SYN para SYN Flood (padrao: {LIMITE_SYN}).",
    )
    parser.add_argument(
        "--limite-icmp",
        type=int,
        default=LIMITE_ICMP,
        help=f"Limite de pacotes ICMP para ICMP Flood (padrao: {LIMITE_ICMP}).",
    )
    parser.add_argument(
        "--cooldown",
        type=float,
        default=COOLDOWN,
        help=f"Tempo minimo entre alertas iguais por IP em segundos (padrao: {COOLDOWN}).",
    )
    parser.add_argument(
        "--intervalo-limpeza",
        type=float,
        default=INTERVALO_LIMPEZA,
        help=f"Intervalo em segundos para limpar IPs inativos (padrao: {INTERVALO_LIMPEZA}).",
    )
    parser.add_argument(
        "--allowlist",
        type=str,
        default="",
        help=(
            "IPs confiaveis separados por virgula (ex: 192.168.0.1). "
            "Evite incluir 127.0.0.1 se for testar no loopback."
        ),
    )
    parser.add_argument(
        "--listar-ifaces",
        action="store_true",
        help="Lista as interfaces disponiveis no Windows e encerra.",
    )
    return parser.parse_args()


def main() -> None:
    if not sys.platform.startswith("win"):
        print("Este script foi configurado exclusivamente para Windows.")
        return

    args = parse_args()
    interfaces = get_if_list()

    if args.listar_ifaces:
        print("Interfaces disponiveis no Windows:")
        for iface in interfaces:
            print(f" - {iface}")
        return

    logger = configurar_logger(args.log)

    if not verificar_privilegios_admin():
        logger.warning(
            "O terminal nao esta rodando como Administrador. "
            "A captura no Windows via Npcap pode falhar sem privilegios elevados."
        )

    iface_selecionada = selecionar_interface_windows(interfaces, args.iface)
    candidatas_loopback = buscar_interfaces_loopback(interfaces)

    if not iface_selecionada:
        logger.warning(
            "Interface de loopback do Windows nao encontrada automaticamente. "
            "Use --listar-ifaces para ver as interfaces ou informe --iface."
        )
    elif len(candidatas_loopback) > 1 and not args.iface:
        logger.info(
            f"Multiplas interfaces de loopback detectadas ({len(candidatas_loopback)}); "
            f"usando '{iface_selecionada}'. Informe --iface para escolher outra."
        )

    allowlist = set(IPS_PERMITIDOS)
    if args.allowlist.strip():
        allowlist.update(ip.strip() for ip in args.allowlist.split(",") if ip.strip())
    if "127.0.0.1" in allowlist:
        logger.warning(
            "127.0.0.1 esta na allowlist: alertas originados no loopback serao ignorados."
        )

    detector = DetectorIDSWindows(
        logger=logger,
        janela_tempo=args.janela,
        limite_portas=args.limite_portas,
        limite_syn=args.limite_syn,
        limite_icmp=args.limite_icmp,
        cooldown=args.cooldown,
        intervalo_limpeza=args.intervalo_limpeza,
        allowlist_ips=allowlist,
    )

    logger.info("IDS Windows rodando... (Ctrl+C para parar)")
    logger.info(f"Interface: {iface_selecionada or 'padrao do Scapy'}")
    logger.info(f"Arquivo de log: {args.log}")
    if allowlist:
        logger.info(f"IPs na allowlist: {', '.join(sorted(allowlist))}")

    try:
        sniff(
            iface=iface_selecionada,
            prn=detector.processar_pacote,
            store=False,
        )
    except PermissionError:
        logger.error(
            "Erro de permissao ao capturar pacotes no Windows. "
            "Abra o Prompt de Comando ou PowerShell como Administrador e verifique o Npcap."
        )
    except KeyboardInterrupt:
        logger.info("IDS encerrado pelo usuario.")


if __name__ == "__main__":
    main()