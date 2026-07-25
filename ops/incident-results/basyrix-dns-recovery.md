# Basyrix DNS recovery result

## Token preflight

- Verify HTTP: 200
- Token status: active
- Token ID prefix: b29de145

## Zone preflight

- Zone lookup HTTP: 200
- Zone resolved: yes

## Worker Route preflight

- Routes API HTTP: 200

| Pattern | Script | Exact match |
|---|---|---|
| auto.basyrix.com/* | auto | yes |
| council.basyrix.com/* | council | yes |
| secops.basyrix.com/* | secops | yes |
| deceng.basyrix.com/* | deceng | yes |

## DNS permission preflight

| Hostname | GET HTTP | Existing records |
|---|---:|---:|

## Conclusion

- Result: FAILED
- Detail: DNS lookup for auto.basyrix.com returned HTTP 403; no write was attempted
- Run: https://github.com/murtazaraj786/Basyrix-Decision-Engine/actions/runs/30137349959
- Recorded: 2026-07-25T00:54:14Z
