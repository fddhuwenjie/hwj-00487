# 局域网扫描报告

- **生成时间**: 2026-06-16 15:52:42
- **目标网段**: `192.168.1.0/24`
- **扫描工具**: netscan.py

## 📊 统计概览

| 指标 | 数值 |
|------|------|
| 主机总数 | 9 台 |
| 开放端口总数 | 39 个 |
| 平均端口/主机 | 4.3 个 |
| 有风险暴露端口 | 18 个 |

## 🛠 服务分布

| 服务 | 数量 | 占比 |
|------|------|------|
| SSH | 7 | 17.9% |
| HTTP | 4 | 10.3% |
| HTTPS | 2 | 5.1% |
| HTTP-Proxy | 2 | 5.1% |
| PostgreSQL | 2 | 5.1% |
| RDP | 2 | 5.1% |
| RPC | 2 | 5.1% |
| MySQL | 1 | 2.6% |
| Redis | 1 | 2.6% |
| VNC | 1 | 2.6% |
| NetBIOS | 1 | 2.6% |
| SMB | 1 | 2.6% |
| FTP | 1 | 2.6% |
| NFS | 1 | 2.6% |
| LPD | 1 | 2.6% |
| IPP | 1 | 2.6% |
| JetDirect | 1 | 2.6% |
| MQTT | 1 | 2.6% |
| Node.js | 1 | 2.6% |
| Flask | 1 | 2.6% |
| MongoDB | 1 | 2.6% |
| Grafana | 1 | 2.6% |
| Kibana | 1 | 2.6% |
| Prometheus | 1 | 2.6% |
| Elasticsearch | 1 | 2.6% |

## 📡 主机列表

### 子网: `192.168.1.0/24`

共 9 台主机

| IP地址 | MAC地址 | 主机名 | 开放端口数 | 开放端口列表 |
|--------|---------|--------|-----------|-------------|
| 192.168.1.10 | `AA:BB:CC:DD:EE:10` | server01.local | 5 | 22/SSH, 80/HTTP, 443/HTTPS, 3306/MySQL, 8080/HTTP-Proxy |
| 192.168.1.11 | `AA:BB:CC:DD:EE:11` | server02.local | 3 | 22/SSH, 5432/PostgreSQL, 6379/Redis |
| 192.168.1.20 | `AA:BB:CC:DD:EE:20` | desktop-01.local | 3 | 22/SSH, 3389/RDP, 5900/VNC |
| 192.168.1.21 | `AA:BB:CC:DD:EE:21` | desktop-02.local | 4 | 135/RPC, 139/NetBIOS, 445/SMB, 3389/RDP |
| 192.168.1.30 | `AA:BB:CC:DD:EE:30` | nas.local | 5 | 21/FTP, 22/SSH, 80/HTTP, 111/RPC, 2049/NFS |
| 192.168.1.40 | `AA:BB:CC:DD:EE:40` | printer.local | 5 | 80/HTTP, 443/HTTPS, 515/LPD, 631/IPP, 9100/JetDirect |
| 192.168.1.50 | `AA:BB:CC:DD:EE:50` | iot-gateway.local | 3 | 22/SSH, 1883/MQTT, 8080/HTTP-Proxy |
| 192.168.1.60 | `AA:BB:CC:DD:EE:60` | dev-server.local | 6 | 22/SSH, 80/HTTP, 3000/Node.js, 5000/Flask, 5432/PostgreSQL, 27017/MongoDB |
| 192.168.1.70 | `AA:BB:CC:DD:EE:70` | monitor.local | 5 | 22/SSH, 3000/Grafana, 5601/Kibana, 9090/Prometheus, 9200/Elasticsearch |

## ⚠️ 安全风险标注

> **警告**: 共发现 18 个高风险端口暴露在局域网中。

| IP地址 | 端口 | 服务 | 风险描述 |
|--------|------|------|---------|
| 192.168.1.10 | 22 | SSH | SSH 暴露管理端口, 建议限制IP白名单 |
| 192.168.1.10 | 3306 | MySQL | MySQL 数据库暴露, 建议仅绑定127.0.0.1 |
| 192.168.1.11 | 22 | SSH | SSH 暴露管理端口, 建议限制IP白名单 |
| 192.168.1.11 | 5432 | PostgreSQL | PostgreSQL 数据库暴露, 建议仅绑定127.0.0.1 |
| 192.168.1.11 | 6379 | Redis | Redis 未授权访问风险极高, 必须设置密码 |
| 192.168.1.20 | 22 | SSH | SSH 暴露管理端口, 建议限制IP白名单 |
| 192.168.1.20 | 3389 | RDP | RDP 远程桌面, 建议开启NLA并限制IP |
| 192.168.1.21 | 135 | RPC | Windows RPC, 常见攻击面 |
| 192.168.1.21 | 139 | NetBIOS | NetBIOS, 存在永恒之蓝风险 |
| 192.168.1.21 | 445 | SMB | SMB, 存在勒索软件风险 |
| 192.168.1.21 | 3389 | RDP | RDP 远程桌面, 建议开启NLA并限制IP |
| 192.168.1.30 | 21 | FTP | FTP 明文传输, 建议使用SFTP |
| 192.168.1.30 | 22 | SSH | SSH 暴露管理端口, 建议限制IP白名单 |
| 192.168.1.50 | 22 | SSH | SSH 暴露管理端口, 建议限制IP白名单 |
| 192.168.1.60 | 22 | SSH | SSH 暴露管理端口, 建议限制IP白名单 |
| 192.168.1.60 | 5432 | PostgreSQL | PostgreSQL 数据库暴露, 建议仅绑定127.0.0.1 |
| 192.168.1.60 | 27017 | MongoDB | MongoDB 数据库暴露, 建议开启认证 |
| 192.168.1.70 | 22 | SSH | SSH 暴露管理端口, 建议限制IP白名单 |

## 📝 主机详情

### 192.168.1.10

- **MAC**: `AA:BB:CC:DD:EE:10`
- **主机名**: server01.local
- **开放端口**:

| 端口 | 服务 | 状态 | Banner/Server/Title |
|------|------|------|---------------------|
| 22 | SSH | open | 📋 `OpenSSH 9.0p1 Debian` |
| 80 | HTTP | open | 🖥 `Apache/2.4.54`<br>📄 Welcome to Server01 |
| 443 | HTTPS | open | 🖥 `Apache/2.4.54`<br>📄 Welcome to Server01 |
| 3306 | MySQL | open | 📋 `8.0.31` |
| 8080 | HTTP-Proxy | open | 🖥 `Tomcat/9.0.65`<br>📄 Tomcat Web App |

### 192.168.1.11

- **MAC**: `AA:BB:CC:DD:EE:11`
- **主机名**: server02.local
- **开放端口**:

| 端口 | 服务 | 状态 | Banner/Server/Title |
|------|------|------|---------------------|
| 22 | SSH | open | 📋 `OpenSSH 8.4p1 RHEL` |
| 5432 | PostgreSQL | open | 📋 `14.5` |
| 6379 | Redis | open | 📋 `Redis 7.0.5` |

### 192.168.1.20

- **MAC**: `AA:BB:CC:DD:EE:20`
- **主机名**: desktop-01.local
- **开放端口**:

| 端口 | 服务 | 状态 | Banner/Server/Title |
|------|------|------|---------------------|
| 22 | SSH | open | 📋 `OpenSSH 9.1p1 Ubuntu` |
| 3389 | RDP | open | - |
| 5900 | VNC | open | - |

### 192.168.1.21

- **MAC**: `AA:BB:CC:DD:EE:21`
- **主机名**: desktop-02.local
- **开放端口**:

| 端口 | 服务 | 状态 | Banner/Server/Title |
|------|------|------|---------------------|
| 135 | RPC | open | - |
| 139 | NetBIOS | open | - |
| 445 | SMB | open | - |
| 3389 | RDP | open | - |

### 192.168.1.30

- **MAC**: `AA:BB:CC:DD:EE:30`
- **主机名**: nas.local
- **开放端口**:

| 端口 | 服务 | 状态 | Banner/Server/Title |
|------|------|------|---------------------|
| 21 | FTP | open | 📋 `vsftpd 3.0.5` |
| 22 | SSH | open | 📋 `OpenSSH 8.2p1` |
| 80 | HTTP | open | 🖥 `lighttpd/1.4.67`<br>📄 NAS Dashboard |
| 111 | RPC | open | - |
| 2049 | NFS | open | - |

### 192.168.1.40

- **MAC**: `AA:BB:CC:DD:EE:40`
- **主机名**: printer.local
- **开放端口**:

| 端口 | 服务 | 状态 | Banner/Server/Title |
|------|------|------|---------------------|
| 80 | HTTP | open | 🖥 `HP HTTP Server`<br>📄 HP LaserJet Configuration |
| 443 | HTTPS | open | 🖥 `HP HTTP Server` |
| 515 | LPD | open | - |
| 631 | IPP | open | - |
| 9100 | JetDirect | open | - |

### 192.168.1.50

- **MAC**: `AA:BB:CC:DD:EE:50`
- **主机名**: iot-gateway.local
- **开放端口**:

| 端口 | 服务 | 状态 | Banner/Server/Title |
|------|------|------|---------------------|
| 22 | SSH | open | 📋 `Dropbear 2022.83` |
| 1883 | MQTT | open | - |
| 8080 | HTTP-Proxy | open | 🖥 `Mosquitto HTTP` |

### 192.168.1.60

- **MAC**: `AA:BB:CC:DD:EE:60`
- **主机名**: dev-server.local
- **开放端口**:

| 端口 | 服务 | 状态 | Banner/Server/Title |
|------|------|------|---------------------|
| 22 | SSH | open | 📋 `OpenSSH 9.2p1 Arch` |
| 80 | HTTP | open | 🖥 `nginx/1.24.0`<br>📄 Dev Server |
| 3000 | Node.js | open | 🖥 `Express`<br>📄 Dev Dashboard |
| 5000 | Flask | open | 🖥 `Werkzeug/2.3.6`<br>📄 Flask API |
| 5432 | PostgreSQL | open | 📋 `15.3` |
| 27017 | MongoDB | open | 📋 `MongoDB 6.0.6` |

### 192.168.1.70

- **MAC**: `AA:BB:CC:DD:EE:70`
- **主机名**: monitor.local
- **开放端口**:

| 端口 | 服务 | 状态 | Banner/Server/Title |
|------|------|------|---------------------|
| 22 | SSH | open | 📋 `OpenSSH 8.6p1` |
| 3000 | Grafana | open | 🖥 `Grafana`<br>📄 Grafana |
| 5601 | Kibana | open | 🖥 `Kibana`<br>📄 Kibana |
| 9090 | Prometheus | open | 🖥 `Prometheus`<br>📄 Prometheus |
| 9200 | Elasticsearch | open | 🖥 `Elasticsearch 8.8.2` |
