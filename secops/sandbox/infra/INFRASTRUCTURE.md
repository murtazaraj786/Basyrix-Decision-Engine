# CAPE Sandbox PoC - Azure Infrastructure

## Overview

The CAPE sandbox PoC is distributed across two Azure resource groups with separate network topologies and clear startup dependencies.

## Resource Groups

### CAPE Infrastructure RG
**Name**: `rg-cape-poc-weu-001`  
**Region**: West Europe  
**Purpose**: Core CAPE host and worker VMs with isolated network

### Webapp RG  
**Name**: `rg-cyber-sandbox-westeurope-001`  
**Region**: West Europe  
**Purpose**: SecOps triage webapp and application services

---

## CAPE Infrastructure (rg-cape-poc-weu-001)

### Network Topology
```
VNet: 10.80.0.0/16
├── Detonation Subnet: 10.80.10.0/24
│   ├── CAPE Worker VM: 10.80.10.4 (capepoc001-cape-worker-01)
│   └── CAPE Host resultserver NIC: 10.80.10.10
├── Investigation Subnet: 10.80.20.0/24
│   └── CAPE Host API NIC: 10.80.20.4 (capepoc001-cape-host)
└── Bastion Subnet: 10.80.1.0/26 (optional)
```

### Virtual Machines

#### CAPE Host (capepoc001-cape-host)
- **Type**: Linux (Ubuntu 22.04 LTS)
- **Size**: Standard_D2s_v3
- **Public IP**: <cape-host-public-ip>
- **Network Interfaces**:
  - API NIC: 10.80.20.4 (investigation subnet) - **Primary**
  - Guest/Resultserver NIC: 10.80.10.10 (detonation subnet)
- **Services**:
  - `cape.service` - CAPE API server (port 8000)
  - `cape-processor.service` - Task processor
  - `cape-rooter.service` - Network isolation
  - `cape-web.service` - Web interface
- **Connectivity**:
  - Webapp → CAPE: 10.80.20.4:8000 (internal VNet)
  - Worker → Result Server: 10.80.10.10:2042 (internal network)

#### CAPE Worker (capepoc001-cape-worker-01)
- **Type**: Windows (Windows 10 Pro 22H2)
- **Size**: Standard_D2s_v3
- **Public IP**: <cape-worker-public-ip>
- **Private IP**: 10.80.10.4 (detonation subnet)
- **Agent**: 
  - `run-agent.ps1` wrapper (auto-restart)
  - Listens on :8000 for CAPE control/status
- **Auto-logon**: `capeworker` / `CapeW0rker#2026`
- **Credentials**:
  - SSH key: kept outside the repo (e.g. `~/.ssh/cape_worker`), jump via CAPE host -- never commit private keys
  - SSH key on CAPE host: `~/.ssh/worker_key`

### Network Security

**Detonation NSG** (10.80.10.0/24):
- Isolates guest/worker traffic
- CAPE host can communicate to worker for control
- Worker can reach result server (10.80.10.10:2042)

**Investigation NSG** (10.80.20.0/24):
- CAPE API traffic
- Webapp can reach CAPE API (10.80.20.4:8000)

### Storage & Secrets

**Storage Account**: `capepoc001evidence`  
- Stores task analysis results, screenshots, network captures

**Key Vault**: `capepoc001-kv`  
- SSH private keys and secrets

### Gold Images

**Shared Image Gallery**: `CAPEGoldImages`
- `cape-host` v1.0.2 - Pre-configured Ubuntu CAPE host with CAPE-side browser baseline tooling and custom browser-content signatures
- `cape-worker-win-v1` v1.0.2 - Pre-configured Windows worker with browser baseline exclusion records under `C:\CAPE`

---

## Webapp Infrastructure (rg-cyber-sandbox-westeurope-001)

### Components

**App Service Plan**: `soc-westeurope-001-asp`  
- Tier: Basic (B1)
- OS: Linux
- Runtime: Node.js 24 LTS

**Web App**: `soc-westeurope-001-soc-web`  
- URL: https://soc-westeurope-001-soc-web.azurewebsites.net
- State: Stopped (by default)
- Submission store: SQLite JSON file at `/home/data/soc-triage/submissions.db`

**Application Insights**: `soc-westeurope-001-appi`  
- Performance monitoring & diagnostics

**Key Vault**: `<key-vault-name>`  
- Stores CAPE credentials, webhook tokens

**VNet**: `soc-westeurope-001-vnet` (separate from CAPE VNet)

### Web App Configuration

Environment variables (set via Bicep deployment):
- `CAPE_BASE_URL=http://10.80.20.4:8000` - Internal VNet connectivity to CAPE API
- `CAPE_ENABLED=true` - Enable CAPE integration
- `SANDBOX_ENGINE_MODE=real` - Use real CAPE (not mock)
- `APP_ENV=production`
- `SUBMISSION_STORE=sqlite`
- `SUBMISSIONS_DB_PATH=/home/data/soc-triage/submissions.db`

---

## Startup Order & Dependencies

### Critical Path
1. **CAPE host VM** boots
2. **CAPE services** start on host (5-10 minutes)
3. **CAPE API** becomes responsive (10.80.20.4:8000)
4. **CAPE worker VM** boots
5. **CAPE agent** starts on worker (auto-restart via run-agent.ps1)
6. **Webapp** App Service can start (independent, but depends on #3 for functionality)

### Startup Times (Approximate)
- VM boot: 2-3 minutes
- CAPE service initialization: 3-5 minutes
- Agent ready: ~8 seconds after restart
- Webapp startup: 1-2 minutes

### Total Startup Time
- **Cold start** (both VMs off): 15-20 minutes
- **Warm start** (VMs already on): 5-10 minutes

---

## Health Checks

### CAPE Host
```powershell
curl http://10.80.20.4:8000/status
```
Expected: 200 OK with status JSON

### CAPE Agent (Worker)
```powershell
curl http://10.80.10.4:8000/status
```
Expected: 200 OK with agent status

### Webapp
```powershell
Get-AzWebApp -Name soc-westeurope-001-soc-web | Select-Object State
```
Expected: State = "Running"

---

## Common Operations

### Start All Infrastructure
```powershell
.\infra\startup-helper.ps1
```

### Start Only CAPE (Skip Webapp)
```powershell
.\infra\startup-helper.ps1 -SkipWebApp
```

### Stop VMs
```powershell
Stop-AzVM -ResourceGroupName rg-cape-poc-weu-001 -Name capepoc001-cape-host
Stop-AzVM -ResourceGroupName rg-cape-poc-weu-001 -Name capepoc001-cape-worker-01
```

### Stop Web App
```powershell
Stop-AzWebApp -ResourceGroupName rg-cyber-sandbox-westeurope-001 -Name soc-westeurope-001-soc-web
```

### SSH to CAPE Host
```powershell
ssh -i infra/cape/ssh/sshcapeadminpair.pem capeadmin@<cape-host-public-ip>
```

### SSH to Worker (via CAPE Host)
```powershell
ssh -J capeadmin@<cape-host-public-ip> -i ~/.ssh/cape_worker capeworker@10.80.10.4
```

### SSH to Worker (from CAPE Host)
```powershell
ssh -i ~/.ssh/worker_key capeworker@10.80.10.4
```

### RDP to Worker
```powershell
# Port forward from CAPE host: 
ssh -i infra/cape/ssh/sshcapeadminpair.pem -L 3389:10.80.10.4:3389 capeadmin@<cape-host-public-ip>
# Then RDP to localhost:3389
```

---

## Architecture Diagram

```
┌─────────────────────────────────────────────────────────────────┐
│                    Internet                                     │
├─────────────┬───────────────────────────────────┬───────────────┤
│             │                                   │               │
│             ▼                                   ▼               ▼
│  <cape-host-public-ip>                        <cape-worker-public-ip>   Browser
│  (CAPE Host Public IP)                (Worker Public IP)
│             │                                   │
│  ┌──────────┴───────────────────────────────────┴──────────────┐
│  │ Azure Virtual Network: 10.80.0.0/16                         │
│  │                                                               │
│  │ ┌────────────────────────────────────────────────────────┐  │
│  │ │ Investigation Subnet: 10.80.20.0/24                  │  │
│  │ │                                                        │  │
│  │ │  CAPE Host: 10.80.20.4 ◄─────────────────────────┐   │  │
│  │ │  ├─ cape.service (8000)                          │   │  │
│  │ │  ├─ cape-processor.service                       │   │  │
│  │ │  ├─ cape-rooter.service                          │   │  │
│  │ │  └─ cape-web.service                             │   │  │
│  │ │                                                   │   │  │
│  │ │  [Also has: 10.80.10.10 - resultserver NIC]     │   │  │
│  │ └────────────────────────────────────────────────────┘  │  │
│  │                                                           │  │
│  │ ┌────────────────────────────────────────────────────────┐  │
│  │ │ Detonation Subnet: 10.80.10.0/24                      │  │
│  │ │                                                        │  │
│  │ │  CAPE Worker: 10.80.10.4                              │  │
│  │ │  ├─ CapeAgent (8000)                                  │  │
│  │ │  ├─ run-agent.ps1 wrapper (auto-restart)              │  │
│  │ │  └─ Auto-logon: capeworker                            │  │
│  │ │                                                        │  │
│  │ │  Result Server: 10.80.10.10:2042 (on host)            │  │
│  │ └────────────────────────────────────────────────────────┘  │
│  └──────────────────────────────────────────────────────────────┘
│
│
└────────────────────────────────────────────────────────────────────

┌──────────────────────────────────────────────────────────────────┐
│        Separate Webapp RG: rg-cyber-sandbox-westeurope-001       │
│                                                                  │
│  ┌────────────────────────────────────────────────────────────┐ │
│  │ Web App: soc-westeurope-001-soc-web                       │ │
│  │ URL: https://soc-westeurope-001-soc-web.azurewebsites.net │ │
│  │ ├─ Node.js App Service                                    │ │
│  │ ├─ SQLite submission store                                │ │
│  │ └─ CAPE_BASE_URL=http://10.80.20.4:8000                  │ │
│  │    (connects to CAPE via private VNet peering or routing) │ │
│  │                                                             │ │
│  │ App Insights: soc-westeurope-001-appi                      │ │
│  │ Key Vault: <key-vault-name>                           │ │
│  └────────────────────────────────────────────────────────────┘ │
└──────────────────────────────────────────────────────────────────┘
```

---

## Troubleshooting

### CAPE API not responding
1. Check CAPE host is running: `Get-AzVM ... | Select PowerState`
2. SSH to host and check services: `sudo systemctl status cape.service`
3. Check host network config: `ifconfig` (should show 10.80.20.4 and 10.80.10.10)

### Worker agent not responding
1. Check worker is running: `Get-AzVM ... | Select PowerState`
2. Check agent wrapper log (on worker): `Get-Content C:\CAPE\run-agent.log -Tail 20`
3. Verify resultserver connectivity: Agent should reach 10.80.10.10:2042

### Webapp can't reach CAPE
1. Verify CAPE API is responding: `curl http://10.80.20.4:8000/status`
2. Check webapp environment variables in Azure Portal (App Service → Configuration)
3. Check Key Vault has required secrets: `az keyvault secret list --vault-name <key-vault-name>`

### IP Conflicts
All private IPs are statically assigned in Azure. If issues occur, check:
- NSG rules not blocking traffic
- Route tables configured correctly for subnet traffic
- VM disks not corrupted (restart may be needed)
