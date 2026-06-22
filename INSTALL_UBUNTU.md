# Install on Ubuntu Linux — Easy Guide

A monitoring + provisioning dashboard for Juniper Apstra. Follow these steps. No coding needed.

## 1. Get the files onto your Ubuntu machine
You received a file named `apstra-lab-monitor.zip` (or `.tar.gz`). Put it in your home folder, then open a **Terminal** (press `Ctrl` + `Alt` + `T`) and unpack it:

```bash
# if it's a .zip
sudo apt-get install -y unzip
unzip apstra-lab-monitor.zip

# OR if it's a .tar.gz
tar -xzf apstra-lab-monitor.tar.gz
```

Go into the folder:

```bash
cd apstra-lab-monitor
```

## 2. Install (run this once)

```bash
bash install.sh
```

It will ask for your password (to install Python) and set everything up automatically.

## 3. Add your Apstra POD login

```bash
nano pods.yaml
```

Change `host`, `username`, and `password` to your real Apstra server. Save with `Ctrl`+`O` then `Enter`, exit with `Ctrl`+`X`. (See `pods.yaml.example` for the format — you can add up to 8 PODs.)

## 4. Start it

```bash
bash start.sh
```

Then open a web browser and go to:

```
http://localhost:8080
```

To stop the app, go back to the Terminal and press `Ctrl` + `C`.

---

## Troubleshooting

- **"Address already in use" / port 8080 busy** — start on another port:
  ```bash
  PORT=9090 bash start.sh
  ```
  then open `http://localhost:9090`.

- **A POD shows offline / red** — check the `host`, `username`, `password` in `pods.yaml` and that the Ubuntu machine can reach the Apstra server (try `ping` or open the Apstra URL in a browser).

- **Want it reachable from another computer** — open the firewall port and use the machine's IP:
  ```bash
  sudo ufw allow 8080/tcp
  ```
  then browse to `http://<this-machine-ip>:8080`.

- **Start over** — delete the `.venv` folder and re-run `bash install.sh`.

## Security note
`pods.yaml` stores passwords in plain text — fine for an isolated lab, but don't share that file or expose port 8080 to the open internet. The app itself has no login screen; anyone who can reach the port can view and change the fabric.
