# LAN Hub

LAN Hub turns one phone or PC into a private hub for your home network. Devices
on the same Wi-Fi can chat, send private messages, share photos, files and
movies, see which devices are active, and use a few network tools — without an
account and without depending on the internet.

It is a single Node.js app with **zero npm dependencies**. The web UI is served
by the same `server.js` file, and all data stays in the folder where you run it.

## Features

- **Home dashboard** — device, storage, activity and unread-message widgets
- **Device scanner** — live LAN scan, device registry, first/last seen,
  friendly names, trusted flags and notes
- **Device tools** — latency test, common-port scan and Wake-on-LAN
- **Chat** — global room, private 1:1 DMs, custom rooms, replies, reactions,
  edit/delete/pin, typing indicator, voice notes and search
- **Files** — folders, drag-and-drop, resumable chunked uploads up to 2 GB,
  image/PDF/audio/video previews, rename/delete and expiring share links
- **Network tools** — gateway/DNS/internet health checks and speed-test history
- **Optional router control** — TP-Link Archer C6 status, block/unblock,
  guest Wi-Fi and reboot through `router.py`
- **Settings** — server name, room PIN, admin PIN, scan interval, retention,
  chat export and backup/restore
- **Installable web app** — add it to a phone home screen from the browser

## Requirements

- Node.js **18 or newer**
- The server device and client devices on the same LAN/Wi-Fi
- Optional, only for Archer C6 router control: Python 3 and
  `tplinkrouterc6u`

There is no `npm install` step.

## Quick start

### Windows

1. Install Node.js LTS from <https://nodejs.org/>.
2. Download or clone this repository.
3. Double-click **`start-windows.bat`**.
4. If Windows Firewall asks, allow Node.js on **Private networks**. Also tick
   **Public networks** if the PC is USB-tethered to a phone, because Windows
   often classifies that connection as Public.
5. Keep the command window open while LAN Hub is running.

Open <http://localhost:3000> on the PC. Other devices should open the LAN
address printed in the command window, for example `http://192.168.0.110:3000`.

### macOS or Linux

```sh
git clone https://github.com/soikat1139/lanchat.git
cd lanchat
chmod +x start-mac-linux.sh
./start-mac-linux.sh
```

Or run it directly:

```sh
node server.js
```

### Android with Termux

```sh
pkg update
pkg install nodejs iproute2 inetutils
termux-wake-lock
node server.js
```

Then open the printed LAN address from another device on the same Wi-Fi.

Android can aggressively kill background Termux processes. LAN Hub therefore
uses a gentler scan on Termux: only six simultaneous pings, and the ping, ARP
and gateway checks run sequentially instead of stacking child processes. For
best results, set Termux battery usage to **Unrestricted** and do not swipe it
away from recents while the hub is running.

## USB-tethered PC

If a phone is on Wi-Fi and a PC is USB-tethered to that phone, LAN Hub on the PC
works between that phone and PC. USB tethering creates a separate small network,
usually `192.168.42.x`; open the exact tether address printed at startup on the
phone.

Other devices on the home Wi-Fi generally cannot reach the PC through the
phone's tether NAT. For the full hub, connect the PC directly to the router by
Wi-Fi or Ethernet.

## Optional Archer C6 router control

Install the Python helper library on the device running LAN Hub:

```sh
# Windows
py -m pip install tplinkrouterc6u

# macOS, Linux or Termux
python3 -m pip install tplinkrouterc6u
```

Then open LAN Hub **Settings**, enter the router host (usually `192.168.0.1`)
and the router admin password, and save.

> The router password is stored in plain text in `settings.json` beside
> `server.js`. Never commit or share that file. It is already covered by this
> repository's `.gitignore`.

The helper targets the Archer C6U/SG family and some related models. If a
hardware version is unsupported, LAN Hub reports the library's real error.

## Data and privacy

LAN Hub stores its data beside `server.js`:

- `messages.json`, `rooms.json`
- `devices.json`
- `files.json`, `shares.json`
- `settings.json`
- `audit.json`, `activity.json`, `speed.json`
- `uploads/` for shared files

These runtime files are ignored by Git. Back up the whole folder if the chats
and uploads matter. To move an existing hub, stop the server and copy those JSON
files plus `uploads/` into the new folder. Do not copy `uploads_tmp/`; it holds
incomplete uploads.

LAN Hub is designed for a trusted home network. Set both a **room PIN** and an
**admin PIN** in Settings if other people use the same Wi-Fi. If no admin PIN
is set, anyone who can open the hub is treated as admin. Do not expose port
3000 directly to the internet.

## Configuration

The port and bind address can be changed with environment variables:

```sh
PORT=8080 HOST=0.0.0.0 node server.js
```

The default is `http://localhost:3000`, listening on all network interfaces.

## Development

Run the smoke test:

```sh
npm test
```

The test copies the server into a temporary directory, starts it on a test
port, checks the main endpoints, and verifies that a third person cannot read a
private DM.

Project layout:

```text
server.js              Node.js server
public/index.html      Web UI served by server.js
router.py              Optional Archer C6 helper
start-windows.bat      Windows launcher
start-mac-linux.sh     macOS/Linux launcher
test/smoke.js          End-to-end smoke test
```

## Troubleshooting

### The server device opens LAN Hub, but a phone cannot

- Put the phone on the main Wi-Fi, not guest Wi-Fi or mobile data.
- Open the printed `192.168...` address on the phone, not `localhost`.
- Allow Node.js through the firewall.
- Turn off AP/client/wireless isolation in the router.
- Keep the server device awake and the terminal window open.

### Some devices do not appear in the scan

Sleeping phones and laptops may ignore ping, and some firewalls block it. Wake
the device, reconnect it to Wi-Fi, then scan again.

### Port 3000 is already in use

Stop the other copy of LAN Hub or start this one with another port:

```sh
PORT=3001 node server.js
```

## Version

Current version: **4.1.0**. See [CHANGELOG.md](CHANGELOG.md).
