Self-signed preview builds of the Shield Windows sensor and browser extension from commit 0cd3a3362f59517ef106efebf73e2212dd9f4a04.

The Windows executable is signed with the included self-signed preview certificate. Its SHA-256 certificate fingerprint is E1:C6:4D:36:E9:AE:8D:04:ED:DD:1F:1D:68:F3:BC:AF:FF:47:CB:6C:73:F6:FD:CD:41:CB:82:AD:65:3A:85:C3. The certificate must be distributed and trusted by the organization's administrators. Windows and SmartScreen do not inherently trust it.

The Chrome extension is a self-signed CRX3 package with extension ID jjdioofcknpmoafkjbaeconnmaalleda. Chrome may restrict installation outside managed distribution.

SHA256SUMS.txt contains the file digests. The associated endpoint backend changes are in draft PR #96 and require deployment before the new detection can be used end to end.
