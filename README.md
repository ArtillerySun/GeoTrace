## Instruction of Running GeoTrace

This program requires **root privileges** to access RAW Sockets.

### 1. Installation

You must install the necessary Python library and obtain the required external files.

1.  **Install Python Dependency:** Use your system's package installer (e.g., `pip`, `pip3`) to install the `geoip2` library:
    ```bash
    pip3 install geoip2
    ```
2.  **External Files:** Ensure both **`GeoLite2-City.mmdb`** and **`GeoLite2-ASN.mmdb`** are placed in the same directory as the script (`geotrace.py`).

### 2. Execution Command

Run the script using the system's Python interpreter with **root privileges (`sudo` in Linux)**:

```bash
sudo python3 geotrace.py <hostname>
```

### 3. Troubleshooting

If you have chosen to use a **virtual environment (venv)** and encounter a `ModuleNotFoundError: No module named 'geoip2'` when running with `sudo`, it is because the `sudo` command defaults to running your **system's Python** and is bypassing the `venv`'s environment path.

To fix this, you must explicitly use the **absolute path** to the Python interpreter located within your virtual environment:

```bash
# Example fix for a virtual environment (venv) user:
sudo /home/user/project/venv/bin/python3 geotrace.py <hostname>
```