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

## DNS restoration


DNS reads are intentionally not required: this incident path only attempts
to create the four expected records. Cloudflare rejects duplicates or conflicts.

| Hostname | Action | API HTTP |
|---|---|---:|

Cloudflare response for auto.basyrix.com:
{"success":false,"errors":[{"code":10000,"message":"Authentication error"}],"messages":[]}

## Conclusion

- Result: FAILED
- Detail: Creating DNS record for auto.basyrix.com returned HTTP 403
- Run: https://github.com/murtazaraj786/Basyrix-Decision-Engine/actions/runs/30137418041
- Recorded: 2026-07-25T00:56:06Z
