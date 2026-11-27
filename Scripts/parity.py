#!/usr/bin/env python3
"""Runs compose files through Docker Compose 2.32.4 and writes Tests/ComposeSecretClaimKitTests/ParityFixture.swift:
whether `docker compose config` refuses each file, whether `docker compose up` refuses it, and for a file that runs,
every file the secrets and configs put in each container (path, which declaration it came from, mode, uid, gid).
Each declaration's content is its own key, so the container shows which one landed on a path.
Usage: python3 -I Scripts/parity.py  (needs docker; about 5 s per case)."""
import json, os, random, subprocess, sys

HOME = os.environ["HOME"]
ROOT = os.path.join(HOME, "dev", "secret-oracle-1127", "parity")
D = "$"
SKIP = ("/proc/", "/sys/", "/dev/", "/usr/", "/lib/", "/bin/", "/sbin/")
SVC = "    image: alpine:3.20\n    command: [\"sleep\", \"infinity\"]\n"

def svc(name, body):
    return "  " + name + ":\n" + SVC + body

HAND = [
    "services:\n" + svc("app", "    secrets:\n      - db_password\n") + "secrets:\n  db_password:\n    file: ./db_password.txt\n",
    "services:\n" + svc("app", "    secrets:\n      - db_password\n"),
    "services:\n" + svc("app", "    configs:\n      - app_conf\n"),
    "services:\n" + svc("app", "    secrets:\n      - api_key\n") + "secrets:\n  api_key:\n    name: api_key\n",
    "services:\n" + svc("app", "    secrets:\n      - api_key\n") + "secrets:\n  api_key:\n    content: api_key\n",
    "services:\n" + svc("app", "    secrets:\n      - api_key\n") + "secrets:\n  api_key:\n    file: ./api_key.txt\n    environment: V_api_key\n",
    "services:\n" + svc("app", "    configs:\n      - c\n") + "configs:\n  c:\n    file: ./c.txt\n    content: c\n",
    "services:\n" + svc("app", "    configs:\n      - c\n") + "configs:\n  c:\n    environment: V_c\n    content: c\n",
    "services:\n" + svc("app", "    configs:\n      - c\n") + "configs:\n  c: {}\n",
    "services:\n" + svc("app", "    secrets:\n      - s\n") + "secrets:\n  s:\n    external: true\n",
    "services:\n" + svc("app", "    secrets:\n      - s\n") + "secrets:\n  s:\n    external: true\n    name: real_s\n",
    "services:\n" + svc("app", "    configs:\n      - c\n") + "configs:\n  c:\n    external: true\n",
    "services:\n" + svc("app", "") + "secrets:\n  s:\n    external: true\n",
    "services:\n" + svc("app", "    secrets:\n      - s\n") + "secrets:\n  s:\n    external: true\n    file: ./s.txt\n",
    "services:\n" + svc("app", "") + "secrets:\n  s:\n    file: ./s.txt\n",
    "services:\n" + svc("app", "    secrets:\n      - source: s\n        target: rel_name\n") + "secrets:\n  s:\n    file: ./s.txt\n",
    "services:\n" + svc("app", "    secrets:\n      - source: s\n        target: sub/inner\n") + "secrets:\n  s:\n    file: ./s.txt\n",
    "services:\n" + svc("app", "    secrets:\n      - source: s\n        target: /etc/abs_s\n") + "secrets:\n  s:\n    file: ./s.txt\n",
    "services:\n" + svc("app", "    secrets:\n      - source: s\n        target: /etc/abs_s\n") + "secrets:\n  s:\n    environment: V_s\n",
    "services:\n" + svc("app", "    configs:\n      - source: c\n        target: rel_c\n") + "configs:\n  c:\n    file: ./c.txt\n",
    "services:\n" + svc("app", "    configs:\n      - source: c\n        target: sub/inner_c\n") + "configs:\n  c:\n    content: c\n",
    "services:\n" + svc("app", "    configs:\n      - source: c\n        target: /etc/app.conf\n") + "configs:\n  c:\n    environment: V_c\n",
    "services:\n" + svc("app", "    secrets:\n      - db_password\n") + "secrets:\n  db_password:\n    name: prod_db_password\n    file: ./db_password.txt\n",
    "services:\n" + svc("app", "    configs:\n      - c\n") + "configs:\n  c:\n    name: other_name\n    content: c\n",
    "services:\n" + svc("app", "    secrets:\n      - source: s\n        mode: 0400\n        uid: \"1000\"\n        gid: \"1000\"\n") + "secrets:\n  s:\n    file: ./s.txt\n",
    "services:\n" + svc("app", "    secrets:\n      - source: s\n        mode: 0400\n        uid: \"1000\"\n        gid: \"1000\"\n") + "secrets:\n  s:\n    environment: V_s\n",
    "services:\n" + svc("app", "    secrets:\n      - source: s\n        mode: 400\n") + "secrets:\n  s:\n    environment: V_s\n",
    "services:\n" + svc("app", "    secrets:\n      - source: s\n        mode: 0o440\n") + "secrets:\n  s:\n    environment: V_s\n",
    "services:\n" + svc("app", "    secrets:\n      - source: s\n        uid: \"1000\"\n") + "secrets:\n  s:\n    environment: V_s\n",
    "services:\n" + svc("app", "    configs:\n      - source: c\n        mode: 0600\n        uid: \"1000\"\n") + "configs:\n  c:\n    content: c\n",
    "services:\n" + svc("app", "    configs:\n      - source: c\n        mode: 0600\n") + "configs:\n  c:\n    file: ./c.txt\n",
    "services:\n" + svc("app", "    secrets:\n      - source: a\n        target: same\n      - source: b\n        target: same\n") + "secrets:\n  a:\n    file: ./a.txt\n  b:\n    file: ./b.txt\n",
    "services:\n" + svc("app", "    secrets:\n      - a\n      - a\n") + "secrets:\n  a:\n    file: ./a.txt\n",
    "services:\n" + svc("app", "    secrets:\n      - source: a\n        target: /etc/same\n    configs:\n      - source: c\n        target: /etc/same\n") + "secrets:\n  a:\n    file: ./a.txt\nconfigs:\n  c:\n    content: c\n",
    "services:\n" + svc("app", "    secrets:\n      - source: a\n        target: /x_same\n    configs:\n      - source: c\n        target: /x_same\n") + "secrets:\n  a:\n    environment: V_a\nconfigs:\n  c:\n    file: ./c.txt\n",
    "services:\n" + svc("app", "    secrets:\n      - source: a\n        target: ./dotted\n") + "secrets:\n  a:\n    file: ./a.txt\n",
    "services:\n" + svc("app", "    secrets:\n      - source: a\n        target: " + D + "{T:-from_default}\n") + "secrets:\n  a:\n    file: ./a.txt\n",
    "services:\n" + svc("app", "    secrets:\n      - a\n") + "secrets:\n  a:\n    file: ./" + D + "{F:-a}.txt\n",
    "services:\n" + svc("one", "    secrets:\n      - a\n") + svc("two", "    secrets:\n      - source: a\n        target: other\n") + "secrets:\n  a:\n    file: ./a.txt\n",
    "services:\n" + svc("app", "    secrets:\n      - a\n    configs:\n      - a\n") + "secrets:\n  a:\n    file: ./a.txt\nconfigs:\n  a:\n    content: a\n",
    "services:\n" + svc("app", "    secrets: [a, b]\n") + "secrets:\n  a:\n    file: ./a.txt\n  b:\n    environment: V_b\n",
    "services:\n" + svc("app", "    configs:\n      - source: c\n") + "configs:\n  c:\n    content: |\n      c\n",
    "services:\n" + svc("app", "    secrets:\n      - source: a\n        target: /run/secrets/custom\n") + "secrets:\n  a:\n    environment: V_a\n",
    "services:\n" + svc("app", "    configs:\n      - source: c\n        target: /run/secrets/conf_here\n") + "configs:\n  c:\n    content: c\n",
    "services:\n" + svc("app", "    secrets:\n      - source: s\n        mode: 0444\n") + "secrets:\n  s:\n    content: s\n",
    "services:\n" + svc("app", "    secrets:\n      - source: a\n        target: /etc/same\n    configs:\n      - source: c\n        target: /etc/same\n") + "secrets:\n  a:\n    environment: V_a\nconfigs:\n  c:\n    content: c\n",
    "services:\n" + svc("app", "    secrets:\n      - source: a\n        target: /etc/same\n    configs:\n      - source: c\n        target: /etc/same\n") + "secrets:\n  a:\n    file: ./a.txt\nconfigs:\n  c:\n    file: ./c.txt\n",
    "services:\n" + svc("app", "    secrets:\n      - source: a\n        target: same\n      - source: b\n        target: same\n") + "secrets:\n  a:\n    file: ./a.txt\n  b:\n    environment: V_b\n",
    "services:\n" + svc("app", "    secrets:\n      - source: a\n        target: same\n      - source: b\n        target: same\n") + "secrets:\n  a:\n    environment: V_a\n  b:\n    file: ./b.txt\n",
    "services:\n" + svc("app", "    secrets:\n      - source: a\n        target: same\n      - source: b\n        target: same\n") + "secrets:\n  a:\n    environment: V_a\n  b:\n    environment: V_b\n",
    "services:\n" + svc("app", "    configs:\n      - source: c\n        target: /etc/c.conf\n      - source: d\n        target: /etc/c.conf\n") + "configs:\n  c:\n    content: c\n  d:\n    file: ./d.txt\n",
    "services:\n" + svc("app", "    secrets:\n      - source: a\n        target: /run/secrets/b\n      - b\n") + "secrets:\n  a:\n    file: ./a.txt\n  b:\n    file: ./b.txt\n",
]

KEYS = ["db_password", "api_key", "token", "tls_cert"]
CKEYS = ["app_conf", "banner", "nginx_conf"]
TARGETS = [None, None, None, "rel_name", "sub/inner", "/etc/abs_t", "/run/secrets/custom", "/opt/k"]

def generated(count, seed=1127):
    rng = random.Random(seed)
    out = []
    for _ in range(count):
        lines = ["services:"]
        decl_s, decl_c = {}, {}
        for name in rng.sample(["app", "worker"], rng.choice([1, 1, 2])):
            body = ""
            for section, keys, store in (("secrets", KEYS, decl_s), ("configs", CKEYS, decl_c)):
                n = rng.choice([0, 1, 1, 2, 3]) if section == "secrets" else rng.choice([0, 0, 1, 2])
                if n == 0:
                    continue
                body += "    " + section + ":\n"
                for _ in range(n):
                    key = rng.choice(keys + (["undeclared"] if rng.random() < 0.08 else []))
                    if key != "undeclared":
                        store.setdefault(key, None)
                    target = rng.choice(TARGETS)
                    own = rng.random() < 0.25
                    if target is None and not own and rng.random() < 0.6:
                        body += "      - " + key + "\n"
                        continue
                    body += "      - source: " + key + "\n"
                    if target:
                        body += "        target: " + target + "\n"
                    if own:
                        body += "        mode: " + rng.choice(["0400", "0440", "0600", "0644"]) + "\n"
                        if rng.random() < 0.5:
                            body += "        uid: \"" + rng.choice(["0", "1000"]) + "\"\n"
            lines.append("  " + name + ":\n" + SVC.rstrip("\n") + ("\n" + body.rstrip("\n") if body else ""))
        for section, store, sources in (("secrets", decl_s, ["file", "file", "environment", "environment", "external", "none", "content"]),
                                        ("configs", decl_c, ["file", "content", "content", "environment", "none", "both"])):
            if not store:
                continue
            lines.append(section + ":")
            for key in store:
                kind = rng.choice(sources) if rng.random() < 0.85 else rng.choice(sources[:2])
                lines.append("  " + key + ":")
                if kind == "file":
                    lines.append("    file: ./" + key + ".txt")
                elif kind == "environment":
                    lines.append("    environment: V_" + key)
                elif kind == "content":
                    lines.append("    content: " + key)
                elif kind == "external":
                    lines.append("    external: true")
                elif kind == "both":
                    lines.append("    file: ./" + key + ".txt")
                    lines.append("    content: " + key)
                else:
                    lines.append("    name: " + key)
                if rng.random() < 0.15:
                    lines.append("    name: renamed_" + key)
        out.append("\n".join(lines) + "\n")
    return out

def sources(text):
    """The `file:` and `environment:` lines of the top-level secrets and configs, with their key."""
    section, key, found = None, None, []
    for line in text.split("\n"):
        if line and not line.startswith(" "):
            section = line.rstrip(":")
        elif section in ("secrets", "configs") and line.startswith("  ") and not line.startswith("   "):
            key = line.strip().split(":")[0]
        elif section in ("secrets", "configs") and line.startswith("    ") and ":" in line:
            field, value = line.strip().split(":", 1)
            if field in ("file", "environment"):
                found.append((key, field, value.strip()))
    return found

def run(args, cwd, env):
    return subprocess.run(args, cwd=cwd, env=env, capture_output=True, text=True, timeout=180)

BASELINE = None

def listing(cwd, env, service, extra):
    script = ("find / -maxdepth 6 -type f 2>/dev/null; for p in " + " ".join(extra) + "; do [ -f \"" + D + "p\" ] && echo \"" + D + "p\"; done")
    found = run(["docker", "compose", "exec", "-T", service, "sh", "-c", script], cwd, env).stdout.split()
    return sorted(set(p for p in found if not p.startswith(SKIP)))

def stat(cwd, env, service, path):
    out = run(["docker", "compose", "exec", "-T", service, "sh", "-c",
               "stat -c '%a %u %g' \"" + path + "\"; cat \"" + path + "\""], cwd, env).stdout.split("\n")
    mode, uid, gid = out[0].split()
    return mode, uid, gid, out[1].strip()

def case(index, text):
    global BASELINE
    folder = os.path.join(ROOT, str(index), "proj")
    os.makedirs(folder, exist_ok=True)
    with open(os.path.join(folder, "compose.yaml"), "w") as handle:
        handle.write(text)
    env = {"PATH": os.environ["PATH"], "HOME": HOME}
    for key, field, value in sources(text):
        if field == "file" and D not in value:
            with open(os.path.join(folder, value), "w") as handle:
                handle.write(key + "\n")
        if field == "environment":
            env[value] = key
    with open(os.path.join(folder, "a.txt"), "w") as handle:
        handle.write("a\n")
    config = run(["docker", "compose", "config", "--format", "json"], folder, env)
    row = {"yaml": text, "configRefused": config.returncode != 0, "upRefused": True, "files": []}
    if config.returncode != 0:
        row["error"] = config.stderr.strip()[-160:]
        return row
    resolved = json.loads(config.stdout)
    up = run(["docker", "compose", "up", "-d", "--quiet-pull"], folder, env)
    try:
        row["upRefused"] = up.returncode != 0
        if up.returncode != 0:
            row["error"] = up.stderr.strip().split("\n")[-1][-160:]
            return row
        for name, service in sorted(resolved.get("services", {}).items()):
            extra = [g["target"] for s in ("secrets", "configs") for g in (service.get(s) or [])
                     if g.get("target", "").startswith("/")]
            if BASELINE is None:
                BASELINE = set(listing(folder, env, name, []))
            for path in listing(folder, env, name, extra):
                if path in BASELINE and path not in extra:
                    continue
                mode, uid, gid, content = stat(folder, env, name, path)
                row["files"].append((name, path, content, mode, uid, gid))
    finally:
        run(["docker", "compose", "down", "-t", "0"], folder, env)
    return row

def swift(value):
    return json.dumps(value)

def main():
    cases = HAND + generated(int(sys.argv[1]) if len(sys.argv) > 1 else 80)
    rows = []
    for index, text in enumerate(cases):
        row = case(index, text)
        rows.append(row)
        print(index, row["configRefused"], row["upRefused"], len(row["files"]), row.get("error", ""), flush=True)
    here = os.path.dirname(os.path.abspath(__file__))
    out = ["// Generated by Scripts/parity.py from Docker Compose 2.32.4 and Docker Engine 27.4 on colima (alpine:3.20).",
           "// Each case ran in a folder named `proj`; file sources are host files (mode 644, uid 501, gid 20 through",
           "// colima's sshfs). Do not edit by hand.", "", "enum ParityFixture {", "    struct Row {",
           "        let yaml: String", "        let configRefused: Bool", "        let upRefused: Bool",
           "        /// Service, path, the declaration whose content is there, mode, uid, gid.",
           "        let files: [(String, String, String, String, String, String)]", "    }", "",
           "    static let rows: [Row] = ["]
    for row in rows:
        files = ", ".join("(" + ", ".join(swift(v) for v in f) + ")" for f in row["files"])
        out.append("        Row(yaml: " + swift(row["yaml"]) + ", configRefused: " + str(row["configRefused"]).lower()
                   + ", upRefused: " + str(row["upRefused"]).lower() + ", files: [" + files + "]),")
    out += ["    ]", "}", ""]
    with open(os.path.join(here, "..", "Tests", "ComposeSecretClaimKitTests", "ParityFixture.swift"), "w") as handle:
        handle.write("\n".join(out))
    with open(os.path.join(ROOT, "rows.json"), "w") as handle:
        json.dump(rows, handle, indent=1)

if __name__ == "__main__":
    main()
