#!/usr/bin/env python3
"""扫描并优选 Cloudflare IP（Windows / macOS / Linux 通用，Python 3.9+，只用标准库）。

流程：
  1. 抽样：对每个 IP 发 TLS + GET /cdn-cgi/trace，读 colo= 得到实际落地机房
  2. 扩展：命中目标地区的 /24 里再多测一些
  3. 复测：每个地区延迟最低的一批候选，各做多次 TCP 握手，统计失败和卡顿，并再次核对机房
  4. 测速：逐个单连接下载，最后按 异常率 -> 下载速度 -> 延迟 排序，输出可直接粘贴到 ADD.txt 的行

--domain 要填自己的节点域名：有些 Cloudflare IP 能打开别的站点，却打不开你的域名，用公共站点测会选出坏节点。
同一个 IP 在不同网络下可能落到不同机房，要在实际使用节点的那张网上跑，并先关掉代理（含 TUN 模式）。

用法（Windows 上把 python3 换成 python 或 py）：
  python3 tools/scan-colo.py --domain 你的.pages.dev --regions SG
  python3 tools/scan-colo.py --domain 你的.pages.dev --regions SG,TPE --ports 443,8443 --threads 128
  python3 tools/scan-colo.py --domain 你的.pages.dev --source official --per-range 100
  python3 tools/scan-colo.py --domain 你的.pages.dev --check ips.txt        # 不扫描，只复测已有节点（ADD.txt 格式，每行一个）
"""
import argparse
import concurrent.futures as cf
import csv
import ipaddress
import json
import os
import random
import re
import socket
import ssl
import statistics
import sys
import time
import urllib.request

OFFICIAL_RANGES = """104.16.0.0/13 104.24.0.0/14 172.64.0.0/13 162.158.0.0/15 108.162.192.0/18
188.114.96.0/20 141.101.64.0/18 190.93.240.0/20 197.234.240.0/22 198.41.128.0/17
173.245.48.0/20 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22 131.0.72.0/22""".split()

# 机房代码 -> 地区标签（备注以地区标签开头，订阅里 region=sg 等才能筛到）
COLO_REGION = {"SIN": "SG", "NRT": "JP", "KIX": "JP", "FUK": "JP", "OKA": "JP",
               "TPE": "TPE", "KHH": "TPE", "HKG": "HK"}
COLO_REGION.update(dict.fromkeys(
    """LAX SJC SEA DFW ORD IAD EWR ATL MIA DEN PHX LAS SLC SAN PDX BOS IAH MSP DTW CLT JAX MCI STL
    BNA SMF OMA ABQ AUS SAT IND CMH PIT PHL RIC ORF TPA MCO RDU BUF CLE HNL ANC MEM MSY OKC TUL
    BOI FSD""".split(), "US"))

SPEED_HOST = "speed.cloudflare.com"
SLOW_EXTRA_MS = 800   # 握手比该 IP 自己的最快值多出这么多，按丢包重传算一次卡顿（SYN 重传约 1 秒）
CHECK_REGION = "NODE"  # --check 时没有落在已知地区的节点用这个标签


def tls_context():
    ctx = ssl.create_default_context()
    if not ctx.cert_store_stats()["x509_ca"]:
        # python.org 的 macOS 安装包默认没有根证书，依次找 certifi 和系统证书
        paths = []
        try:
            import certifi
            paths.append(certifi.where())
        except ImportError:
            pass
        paths += ["/etc/ssl/cert.pem", "/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt"]
        for path in paths:
            if os.path.isfile(path):
                ctx.load_verify_locations(path)
                break
    return ctx


def tcp_connect(ip, port, timeout):
    """返回 (socket, 握手毫秒)，失败抛 OSError。"""
    start = time.perf_counter()
    sock = socket.create_connection((ip, port), timeout)
    return sock, (time.perf_counter() - start) * 1000


def http_get(ctx, ip, port, host, path, timeout, limit=None):
    """直连指定 IP 发 HTTPS GET，timeout 是整个请求的上限。
    返回 (握手毫秒, 状态码, 正文, 正文字节数, 正文下载秒数)；超时但已收到正文时按已收到的部分返回。"""
    deadline = time.perf_counter() + timeout
    sock, ms = tcp_connect(ip, port, timeout)
    try:
        sock.settimeout(max(0.01, deadline - time.perf_counter()))
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            tls.sendall((f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: curl/8.0\r\n"
                         "Accept: */*\r\nConnection: close\r\n\r\n").encode())
            start = time.perf_counter()
            head, body, size, in_body = b"", b"", 0, False
            while True:
                left = deadline - time.perf_counter()
                if left <= 0:
                    if not in_body:
                        raise socket.timeout("timed out")
                    break
                tls.settimeout(left)
                try:
                    data = tls.recv(65536)
                except socket.timeout:
                    if not in_body:
                        raise
                    break
                if not data:
                    break
                if not in_body:
                    head += data
                    if b"\r\n\r\n" not in head:
                        continue
                    head, data = head.split(b"\r\n\r\n", 1)
                    in_body = True
                size += len(data)
                if limit is None:
                    body += data
                elif size >= limit:
                    break
            match = re.match(rb"HTTP/\S+ (\d+)", head)
            return ms, int(match[1]) if match else 0, body, size, time.perf_counter() - start
    finally:
        sock.close()


def probe(ctx, ip, port, domain, timeout):
    """返回 (机房代码, 握手毫秒)，不通返回 None。"""
    try:
        ms, _, body, _, _ = http_get(ctx, ip, port, domain, "/cdn-cgi/trace", timeout)
    except (OSError, ValueError):
        return None
    match = re.search(rb"^colo=(\w+)", body, re.M)
    return (match[1].decode(), ms) if match else None


def proxy_intercepting():
    """192.0.2.1 是文档专用地址，正常网络不可能连上；能连上说明有代理 / TUN 在本机接管流量。"""
    try:
        sock, _ = tcp_connect("192.0.2.1", 443, 2)
    except OSError:
        return False
    sock.close()
    return True


def run_pool(func, items, threads, label, on_result):
    """并发执行，每 5 秒报一次进度；Ctrl+C 时丢弃排队中的任务。"""
    if not items:
        return
    print(f"[{label}] 共 {len(items)} 个，{min(threads, len(items))} 并发 ...", flush=True)
    start = last = time.monotonic()
    pool = cf.ThreadPoolExecutor(threads)
    try:
        pending = {pool.submit(func, item): item for item in items}
        total = len(pending)
        while pending:
            done, _ = cf.wait(pending, timeout=1, return_when=cf.FIRST_COMPLETED)
            for future in done:
                on_result(pending.pop(future), future.result())
            if time.monotonic() - last >= 5:
                last = time.monotonic()
                print(f"  进度 {total - len(pending)}/{total}，用时 {last - start:.0f}s", flush=True)
    finally:
        pool.shutdown(wait=False, cancel_futures=True)


def load_prefixes(ctx, out_dir, refresh):
    cache = os.path.join(out_dir, "cf-prefixes.txt")

    def read_cache():
        with open(cache, encoding="utf-8-sig") as f:
            return [line.strip() for line in f if line.strip()]

    if not refresh and os.path.exists(cache) and time.time() - os.path.getmtime(cache) < 7 * 86400:
        return read_cache()
    try:
        found = set()
        for asn in ("AS13335", "AS209242"):
            url = f"https://stat.ripe.net/data/announced-prefixes/data.json?resource={asn}"
            with urllib.request.urlopen(url, timeout=60, context=ctx) as resp:
                data = json.load(resp)
            found.update(p["prefix"] for p in data["data"]["prefixes"] if ":" not in p["prefix"])
        if found:
            with open(cache, "w", encoding="ascii") as f:
                f.write("\n".join(sorted(found)) + "\n")
            return sorted(found)
    except (OSError, ValueError, KeyError) as e:
        print(f"拉取 ASN 网段失败：{e}")
    if os.path.exists(cache):
        print("使用旧缓存")
        return read_cache()
    print("退回官方网段列表")
    return OFFICIAL_RANGES


def random_ips(cidr, count):
    """网段内随机取不重复的主机地址（跳过网络号和广播地址）。"""
    net = ipaddress.ip_network(cidr, strict=False)
    if net.num_addresses <= 2:
        return [str(net[0])]
    count = min(count, net.num_addresses - 2)
    return [str(net[i]) for i in random.sample(range(1, net.num_addresses - 1), count)]


def scan(args, ctx, csv_path):
    """抽样 + 扩展，返回 {(ip, port): (colo, ms)}。边测边写 CSV，中途 Ctrl+C 已测通的也保留。"""
    if args.source == "asn":
        prefixes = load_prefixes(ctx, args.out_dir, args.refresh)
        print(f"网段数 {len(prefixes)}")
        plan = []
        for prefix in prefixes:
            bits = int(prefix.split("/")[1])
            plan.append((prefix, max(1, round(args.per_prefix * 2 ** (max(0, 24 - bits) / 2)))))
    else:
        plan = [(prefix, args.per_range) for prefix in OFFICIAL_RANGES]

    results, tested = {}, set()
    with open(csv_path, "w", encoding="utf-8-sig", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["IP", "Port", "Colo", "Ms"])

        def record(node, result):
            if not result:
                return
            results[node] = result
            writer.writerow([*node, result[0], round(result[1])])
            f.flush()

        def run(ips, label):
            nodes = list(dict.fromkeys((ip, port) for ip in ips for port in args.ports))
            nodes = [n for n in nodes if n not in tested]
            tested.update(nodes)
            random.shuffle(nodes)
            run_pool(lambda n: probe(ctx, *n, args.domain, args.timeout), nodes, args.threads, label, record)

        run([ip for prefix, count in plan for ip in random_ips(prefix, count)], "抽样")
        if args.expand:
            hits = sorted({ip.rsplit(".", 1)[0] + ".0/24" for (ip, _), (colo, _) in results.items()
                           if COLO_REGION.get(colo) in args.regions})
            run([ip for net in hits for ip in random_ips(net, args.expand)], f"扩展 {len(hits)} 个命中的 /24")

    print(f"\n===== 机房分布（连通 {len(results)} / {len(tested)}）=====")
    by_colo = {}
    for colo, ms in results.values():
        by_colo.setdefault(colo, []).append(ms)
    for colo, values in sorted(by_colo.items(), key=lambda kv: -len(kv[1])):
        print(f"{colo:<5} {len(values):>4} 个  最低 {min(values):.0f}ms")
    return results


def retest(ctx, node, args):
    """多次 TCP 握手统计失败和卡顿，再查两次机房。"""
    times, failed = [], 0
    time.sleep(random.random() * args.interval)  # 错开起跑，避免同时发包
    for _ in range(args.rounds):
        try:
            sock, ms = tcp_connect(*node, args.timeout)
            sock.close()
            times.append(ms)
        except OSError:
            failed += 1
        time.sleep(args.interval)
    slow = sum(ms >= min(times) + SLOW_EXTRA_MS for ms in times)
    probes = [probe(ctx, *node, args.domain, args.timeout) for _ in range(2)]
    return {"node": node, "failed": failed, "slow": slow, "bad": (failed + slow) / args.rounds,
            "ms": statistics.median(times) if times else None,
            "colos": sorted({p[0] for p in probes if p}), "mbps": None}


def measure_speed(ctx, node, args):
    try:
        size = args.speed_mb * 1_000_000
        _, status, _, got, seconds = http_get(ctx, *node, SPEED_HOST, f"/__down?bytes={size}", 10, limit=size)
    except (OSError, ValueError):
        return None
    return got * 8 / seconds / 1e6 if status == 200 and got and seconds > 0 else None


def read_nodes(path):
    nodes = []
    with open(path, encoding="utf-8-sig") as f:
        for line in f:
            match = re.match(r"\s*(\d+\.\d+\.\d+\.\d+)(?::(\d+))?\s*(?:#|$)", line)
            if match:
                nodes.append((match[1], int(match[2] or 443)))
    return list(dict.fromkeys(nodes))


def rank(row):
    return row["bad"], -(row["mbps"] or 0), row["ms"] or 9999


def evaluate(args, ctx, groups, csv_path):
    """groups: {地区: [节点]}。复测、测速、排序并输出；地区为 None 表示按复测得到的机房归类。"""
    rows = []
    nodes = {node: region for region, members in groups.items() for node in members}
    print()
    run_pool(lambda n: retest(ctx, n, args), list(nodes), min(args.threads, 32),
             f"复测 每个 {args.rounds} 次", lambda _, row: rows.append(row))
    by_region = {}
    for row in rows:
        regions = {COLO_REGION.get(colo) for colo in row["colos"]}
        expected = nodes[row["node"]]
        if expected is None:
            row["region"] = (regions.pop() if len(regions) == 1 else None) or CHECK_REGION
        else:
            row["region"] = expected
            if regions != {expected}:
                row["note"] = "机房不符" if regions else "机房查询失败"
        if row["bad"] > args.max_bad:
            row["note"] = "异常率过高"
        by_region.setdefault(row["region"], []).append(row)

    if args.speed_mb:
        chosen = []
        for members in by_region.values():
            good = sorted((r for r in members if "note" not in r), key=rank)
            chosen += good if args.check else good[:args.top * 2]
        if chosen:
            print(f"[测速] 共 {len(chosen)} 个，逐个下载 {args.speed_mb}MB ...", flush=True)
        for row in chosen:
            row["mbps"] = measure_speed(ctx, row["node"], args)

    fmt = lambda value: "-" if value is None else f"{value:.0f}"
    with open(csv_path, "w", encoding="utf-8-sig", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["Region", "IP", "Port", "Colo", "Rounds", "Failed", "Slow", "MedianMs", "Mbps", "Note"])
        for region, members in by_region.items():
            members.sort(key=lambda r: ("note" in r, *rank(r)))
            print(f"\n===== {region} 复测结果 =====")
            for r in members:
                ip, port = r["node"]
                colo = "/".join(r["colos"]) or "-"
                print(f"{ip + ':' + str(port):<21} {colo:<7} 失败 {r['failed']}/{args.rounds}  卡顿 {r['slow']}  "
                      f"{fmt(r['ms'])}ms  {fmt(r['mbps'])}Mbps  {r.get('note', '')}".rstrip())
                writer.writerow([region, ip, port, colo, args.rounds, r["failed"], r["slow"],
                                 fmt(r["ms"]), fmt(r["mbps"]), r.get("note", "")])

    print(f"\n===== 复制到 ADD.txt（每个地区最多 {args.top} 个）=====")
    for region in (by_region if args.check else args.regions):
        good = [r for r in by_region.get(region, []) if "note" not in r][:args.top]
        for i, r in enumerate(good, 1):
            speed = f" {r['mbps']:.0f}Mbps" if r["mbps"] else ""
            print(f"{r['node'][0]}:{r['node'][1]}#{region}-{i} {'/'.join(r['colos']) or '-'} {r['ms']:.0f}ms{speed}")
        if not good:
            print(f"# {region}：没有合格的 IP")


def parse_args():
    split = lambda s: [x.strip().upper() for x in s.split(",") if x.strip()]
    p = argparse.ArgumentParser(description="扫描并优选 Cloudflare IP（先关掉代理，含 TUN 模式）")
    p.add_argument("--regions", type=split, default=["TPE", "SG", "US"], help="目标地区，逗号分隔，默认 TPE,SG,US")
    p.add_argument("--ports", type=lambda s: [int(x) for x in split(s)], default=[443], help="端口，逗号分隔，默认 443")
    p.add_argument("--top", type=int, default=5, help="每个地区输出几个，默认 5")
    p.add_argument("--check", metavar="FILE", help="不扫描，只复测文件里的节点（ADD.txt 格式）")
    p.add_argument("--source", choices=["asn", "official"], default="asn", help="asn: 全部宣告网段；official: 官方 15 个大段")
    p.add_argument("--per-prefix", type=int, default=2, help="asn 模式每个 /24 抽几个，更大的段按大小加倍")
    p.add_argument("--per-range", type=int, default=40, help="official 模式每个大段抽几个")
    p.add_argument("--expand", type=int, default=24, help="命中的 /24 里再测几个，0 关闭")
    p.add_argument("--threads", type=int, default=64, help="扫描并发数")
    p.add_argument("--timeout", type=float, default=3, help="单次探测超时秒数")
    p.add_argument("--candidates", type=int, default=20, help="每个地区取延迟最低的几个进入复测")
    p.add_argument("--rounds", type=int, default=30, help="复测时每个 IP 的握手次数")
    p.add_argument("--interval", type=float, default=0.5, help="复测握手间隔秒数")
    p.add_argument("--max-bad", type=float, default=0.1, help="失败加卡顿的比例超过它就淘汰，默认 0.1")
    p.add_argument("--speed-mb", type=int, default=3, help="测速下载大小 MB，0 关闭")
    p.add_argument("--domain", required=True, help="自己的节点域名（如 xxx.pages.dev）。有些 Cloudflare IP 能开别的站，却开不了你的域名")
    p.add_argument("--out-dir", default=os.path.dirname(os.path.abspath(__file__)), help="CSV 和网段缓存目录，默认脚本同目录")
    p.add_argument("--refresh", action="store_true", help="重新拉取网段（默认复用 7 天内的缓存）")
    p.add_argument("--force", action="store_true", help="检测到代理接管流量时仍继续")
    args = p.parse_args()
    if args.rounds < 1 or args.threads < 1 or args.top < 1 or args.candidates < 1:
        p.error("--rounds / --threads / --top / --candidates 必须大于 0")
    unknown = set(args.regions) - set(COLO_REGION.values())
    if unknown:
        p.error(f"不支持的地区 {','.join(sorted(unknown))}，可选 {','.join(sorted(set(COLO_REGION.values())))}")
    return args


def main():
    for stream in (sys.stdout, sys.stderr):  # Windows 重定向输出时默认不是 UTF-8
        stream.reconfigure(encoding="utf-8", errors="replace")
    args = parse_args()
    if proxy_intercepting():
        print("检测到代理 / TUN 正在接管本机流量，测到的不是直连结果。请先关掉代理再跑。")
        if not args.force:
            return 1
    os.makedirs(args.out_dir, exist_ok=True)
    ctx = tls_context()
    base = os.path.join(args.out_dir, time.strftime("scan-colo-%Y%m%d-%H%M%S"))
    if args.check:
        groups = {None: read_nodes(args.check)}
        if not groups[None]:
            print(f"{args.check} 里没有可识别的 IP")
            return 1
    else:
        results = scan(args, ctx, base + ".csv")
        groups = {}
        for region in args.regions:
            hits = [n for n, (colo, _) in results.items() if COLO_REGION.get(colo) == region]
            groups[region] = sorted(hits, key=lambda n: results[n][1])[:args.candidates]
        print(f"\n扫描结果：{base}.csv")
    evaluate(args, ctx, groups, base + "-final.csv")
    print(f"\n复测结果：{base}-final.csv")
    return 0


if __name__ == "__main__":
    try:
        code = main()
    except KeyboardInterrupt:
        print("\n已中断，已测通的扫描结果保留在 CSV 里")
        sys.stdout.flush()
        os._exit(130)  # 不等还在跑的探测线程
    sys.exit(code)
