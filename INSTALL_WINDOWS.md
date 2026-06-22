# Install on Windows 11 — Easy Guide

A monitoring + provisioning dashboard for Juniper Apstra. Follow these steps. No coding needed — just double-clicks.

## 1. Unzip
Right-click `apstra-lab-monitor-windows.zip` → **Extract All...** → Extract.
Open the extracted `apstra-lab-monitor` folder.

## 2. Install (do this once)
Double-click **`install.bat`**.

- If Windows shows a blue "Windows protected your PC" box: click **More info → Run anyway**.
- If it says Python wasn't found, it installs Python automatically, then asks you to **close the window and double-click `install.bat` again**. Do that.

Wait until it says `Install complete`.

## 3. Add your Apstra POD login
The installer creates `pods.yaml`. Open it with Notepad (right-click `pods.yaml` → Open with → Notepad), or run:

```
notepad pods.yaml
```

Change `host`, `username`, and `password` to your real Apstra server. Save (Ctrl+S) and close.
See `pods.yaml.example` for the format — you can add up to 8 PODs.

## 4. Start it
Double-click **`start.bat`**.
Your browser opens at **http://localhost:8080** automatically.

To stop: close the black window (or press `Ctrl` + `C` in it).

---

## Troubleshooting

- **"Windows protected your PC" popup** — this is normal for unsigned scripts. Click **More info → Run anyway**.

- **Port 8080 already in use** — open the folder, hold `Shift` + right-click → "Open in Terminal", then:
  ```
  set PORT=9090
  start.bat
  ```
  and open `http://localhost:9090`.

- **A POD shows offline / red** — check `host`, `username`, `password` in `pods.yaml`, and that this PC can reach the Apstra server (open the Apstra URL in a browser).

- **Want other PCs to reach it** — Windows Firewall will prompt the first time you run it; click **Allow access**. Then browse to `http://<this-pc-ip>:8080` from the other machine.

- **Start over** — delete the `.venv` folder and double-click `install.bat` again.

## Security note
`pods.yaml` stores passwords in plain text — fine for an isolated lab, but don't share that file or expose port 8080 to the open internet. The app has no login screen; anyone who can reach the port can view and change the fabric.
