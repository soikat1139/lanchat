#!/usr/bin/env python3
"""LAN Hub router helper — talks to a TP-Link Archer C6 (C6U/SG family)
via the tplinkrouterc6u library.

Called by server.js only, always as:
  python3 router.py <cmd> --host <ip> --password <pw> [extra args]

Commands: status | block | unblock | blocked | reboot | guest
Prints exactly one JSON object on stdout and nothing else on stdout.
On any failure prints {"ok": false, "error": "..."} and exits 1.
The password is NEVER printed.

Install the library first on the server device (Termux):
  pip install tplinkrouterc6u
"""

import argparse
import json
import sys


def fail(msg):
    print(json.dumps({"ok": False, "error": str(msg)[:300]}))
    sys.exit(1)


def main():
    p = argparse.ArgumentParser(prog="router.py")
    p.add_argument("cmd", choices=["status", "block", "unblock", "blocked", "reboot", "guest"])
    p.add_argument("--host", required=True)
    p.add_argument("--password", required=True)
    p.add_argument("--mac", default="")
    p.add_argument("--name", default="")
    p.add_argument("--enable", choices=["on", "off"], default=None)
    args = p.parse_args()

    try:
        from tplinkrouterc6u import Connection, TplinkRouterProvider
    except ImportError:
        fail("tplinkrouterc6u is not installed — run: pip install tplinkrouterc6u")

    client = None
    try:
        client = TplinkRouterProvider.get_client("http://" + args.host, args.password)
        client.authorize()

        if args.cmd == "status":
            st = client.get_status()
            try:
                fw = client.get_firmware()
            except Exception:
                fw = None
            out = {
                "ok": True,
                "status": {
                    "clients_total": getattr(st, "clients_total", None),
                    "wan_ipv4_addr": getattr(st, "wan_ipv4_addr", None),
                    "guest_2g_enable": getattr(st, "guest_2g_enable", None),
                    "guest_5g_enable": getattr(st, "guest_5g_enable", None),
                    "wifi_2g_enable": getattr(st, "wifi_2g_enable", None),
                    "wifi_5g_enable": getattr(st, "wifi_5g_enable", None),
                    "mem_usage": getattr(st, "mem_usage", None),
                    "wan_ipv4_uptime": getattr(st, "wan_ipv4_uptime", None),
                },
                "firmware": (
                    {
                        "model": getattr(fw, "model", None),
                        "hardware_version": getattr(fw, "hardware_version", None),
                        "firmware_version": getattr(fw, "firmware_version", None),
                    }
                    if fw
                    else None
                ),
            }

        elif args.cmd == "blocked":
            devs = client.get_blocked_devices() or []
            out = {
                "ok": True,
                "blocked": [
                    {"mac": str(getattr(d, "_macaddr", "")), "hostname": getattr(d, "hostname", "")}
                    for d in devs
                ],
            }

        elif args.cmd == "block":
            if not args.mac:
                fail("mac is required for block")
            client.block_device(args.mac, args.name or "")
            # block_device only edits the blacklist — it does NOT turn
            # Access Control on. Without that, the block has no effect.
            warning = None
            try:
                ac = client.get_access_control()
                if not getattr(ac, "enable", False) or getattr(ac, "mode", "") != "blacklist":
                    client.set_access_control(enable=True, mode="blacklist")
            except Exception as e:
                warning = "block saved but Access Control could not be enabled: " + str(e)[:150]
            out = {"ok": True, "blocked": args.mac}
            if warning:
                out["warning"] = warning

        elif args.cmd == "unblock":
            if not args.mac:
                fail("mac is required for unblock")
            client.unblock_device(args.mac)
            out = {"ok": True, "unblocked": args.mac}

        elif args.cmd == "reboot":
            client.reboot()
            out = {"ok": True, "rebooting": True}

        elif args.cmd == "guest":
            if args.enable is None:
                fail("--enable on|off is required for guest")
            enable = args.enable == "on"
            client.set_wifi(Connection.GUEST_2G, enable)
            client.set_wifi(Connection.GUEST_5G, enable)
            out = {"ok": True, "guest": args.enable}

        print(json.dumps(out))
    except SystemExit:
        raise
    except Exception as e:
        fail(str(e) or e.__class__.__name__)
    finally:
        if client is not None:
            try:
                client.logout()
            except Exception:
                pass


if __name__ == "__main__":
    main()
