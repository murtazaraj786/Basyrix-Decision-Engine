# Azure CAPE PoC Quick Start Checklist

Use this checklist to move through the testing phases in order.

## Prerequisites ✓

- [ ] Azure CLI installed: `az --version`
- [ ] Logged into Azure: `az login`
- [ ] Bicep available: `az bicep version`
- [ ] SSH key configured and working
- [ ] `.env.vs-ent-poc` file populated with Azure subscription and SSH key

## Phase 1: Deploy Infrastructure 🚀

### Step 1: Validate Configuration
```powershell
./scripts/validate-vs-ent-poc.ps1
```
- [ ] All checks pass ✓
- [ ] No missing environment variables

### Step 2: Deploy CAPE Infrastructure
```powershell
./scripts/deploy-vs-ent-poc.ps1
```
- [ ] Deployment started and monitored
- [ ] Completed without errors (15-20 min)
- [ ] **Note CAPE Host Public IP** from Azure Portal or:
  ```powershell
  az vm show -d -g rg-cape-poc-weu-001 -n capepoc001-cape-host --query publicIps -o tsv
  ```

## Phase 2: Bootstrap CAPE Host 🛠️

### Step 3: Monitor Cloud-Init (run from CAPE host)
```bash
ssh -i ~/.ssh/id_ed25519 capeadmin@<CAPE_HOST_IP>
cloud-init status
sudo tail -50 /var/log/cape-bootstrap.log
```
- [ ] Cloud-init shows `done` status
- [ ] CAPE bootstrap log completes with "Next steps" message
- [ ] No critical errors in log

### Step 4: Verify CAPE Services
```bash
sudo systemctl status cape.service cape-processor.service cape-web.service
```
- [ ] All three services are `active (running)`
- [ ] No "failed" status messages

### Step 5: Test CAPE API Locally
```bash
curl http://localhost:8000/apiv2/tasks/list/
```
- [ ] Returns valid JSON response
- [ ] Shows empty task list: `{"tasks": []}`

## Phase 3: Deploy Webapp 🌐

### Step 6: Deploy Webapp Code
```powershell
./scripts/deploy-webapp-code.ps1
```
- [ ] Deployment started
- [ ] Completed without errors (10-15 min)
- [ ] **Note Webapp URL** from output or:
  ```powershell
  az webapp show -n socpoc001-soc-web -g rg-cape-poc-weu-001 --query "defaultHostName" -o tsv
  ```

### Step 7: Verify Webapp Health
```bash
curl https://<WEBAPP_URL>/api/health
```
- [ ] Returns: `{"status":"ok","service":"soc-triage-webapp"}`

### Step 8: Check CAPE Engine Configuration
```bash
curl https://<WEBAPP_URL>/api/engines/status
```
- [ ] CAPE engine shows: `"enabled": true, "configured": true`
- [ ] If `"configured": false`, check troubleshooting section in AZURE_POC_TESTING_GUIDE.md

## Phase 4: Test Sample Submission 📤

### Step 9: Prepare Test Sample
```powershell
# Create safe test file (not real malware)
$testFile = "$env:TEMP\test-sample.txt"
"Test executable content" | Out-File $testFile -Encoding ASCII
```
- [ ] Test file created

### Step 10: Submit via Webapp UI
1. Open `https://<WEBAPP_URL>` in browser
2. Click "Submit Sample"
3. Fill form:
   - Sample Name: "Test Sample 1"
   - Source: "Azure PoC"
   - Select test file
   - Machine: auto-detect
4. Click "Submit"
5. **Note Submission ID** shown in response

- [ ] Submission ID received
- [ ] Status page loads without errors

### Step 11: Monitor Analysis Progress
In webapp dashboard:
1. Click on your submission ID
2. Watch status change: `submitted` → `running` → `completed`
3. Should take 30-60 seconds for test file

- [ ] Status progressed beyond "submitted"
- [ ] No errors in status display
- [ ] **If stuck on "submitted" for >2 min**, check troubleshooting in testing guide

## Phase 5: Verify Results Flow ✅

### Step 12: Check Submission Status API
```bash
curl https://<WEBAPP_URL>/api/submissions/<SUBMISSION_ID>
```
- [ ] Returns JSON with submission details
- [ ] Shows final `status: "completed"`
- [ ] Contains `engine_job_id` from CAPE

### Step 13: Get Analysis Summary
```bash
curl https://<WEBAPP_URL>/api/submissions/<SUBMISSION_ID>/summary
```
- [ ] Returns analysis results
- [ ] Contains fields: `verdict`, `confidence`, `process_tree`
- [ ] For test file, verdict should be "clean" or "unknown"

### Step 14: Verify Evidence Collection
```bash
curl https://<WEBAPP_URL>/api/submissions/<SUBMISSION_ID>/evidence
```
- [ ] Returns array of evidence items
- [ ] May include: screenshots, pcap, dropped_files
- [ ] Empty array is OK for test file (depends on CAPE configuration)

## Phase 6: Document Final Configuration 📋

### Step 15: Create Deployment Record
Create a file: `docs/DEPLOYMENT_RECORD_<DATE>.md` with:

```markdown
# Azure CAPE PoC Deployment Record - 2026-06-25

## Infrastructure
- Region: West Europe
- Resource Group: rg-cape-poc-weu-001
- CAPE Host IP (private): 10.80.20.4
- CAPE Host IP (public): <PUBLIC_IP>
- Worker VM IP (private): 10.80.10.11

## Credentials
- CAPE Admin: capeadmin
- Worker Admin: capeworker
- SSH Key: ~/.ssh/id_ed25519 (or configured)

## Endpoints
- CAPE API: http://10.80.20.4:8000
- Webapp URL: https://socpoc001-soc-web-<unique>.azurewebsites.net
- CAPE Web UI: http://<CAPE_HOST_PUBLIC_IP>:8000 (if exposed via NSG)

## Test Results
- First submission ID: <SUBMISSION_ID>
- Status flow verified: submitted → completed ✓
- Evidence collection: [screenshots/pcap/dropped_files]
- Dashboard display: Working ✓

## Configuration Notes
- Deployment Model: Single worker VM
- Worker Image: Windows 10 Enterprise 22H2 (marketplace)
- Submission Store: SQLite (local)
- Golden Image: [Pending/Created]
```

- [ ] Record created and saved
- [ ] All endpoints documented
- [ ] Test results recorded

## Success Criteria ✅

You have successfully completed the Azure CAPE PoC when:

- [ ] CAPE host is running and responsive on port 8000
- [ ] Worker VM is booted and accessible
- [ ] Webapp is deployed and accessible via HTTPS
- [ ] At least one malware sample submitted and analyzed
- [ ] Analysis results visible in webapp dashboard
- [ ] Results retrievable via API
- [ ] Deployment documented for future reference

## Troubleshooting Quick Links

- **CAPE not responding:** See "Issue: CAPE Host Cloud-Init Timeout" in AZURE_POC_TESTING_GUIDE.md
- **Worker not discovered:** See "Issue: Worker VM Not Discovered by CAPE"
- **Webapp can't reach CAPE:** See "Issue: Webapp Cannot Reach CAPE API"
- **Submission stuck:** See "Issue: Submission Stuck in 'submitted' State"

## Next Steps After Success

1. Test with multiple sample submissions
2. Experiment with different file types (PS1, VBS, DLL)
3. Review CAPE machinery configuration in Azure docs
4. Consider scaling to multiple worker VMs
5. Integrate with SOC platform for automated case creation
6. Set up Log Analytics for production monitoring

## Optional: Advanced Testing

Once basic flow works, try:

```powershell
# Test with real but safe samples (e.g., EICAR test file)
$eicar = 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
[System.IO.File]::WriteAllText("$env:TEMP\eicar.txt", $eicar)

# Submit with specific CAPE options
curl -X POST https://<WEBAPP_URL>/api/submissions \
  -H "Content-Type: application/json" \
  -d '{
    "sampleName": "EICAR Test",
    "source": "advanced test",
    "machine": "win10-cape",
    "timeout": 30,
    "memory": true
  }'
```

---

**Last Updated:** 2026-06-25  
**Status:** Ready for Testing  
**Next Action:** Run Phase 1 validation script
