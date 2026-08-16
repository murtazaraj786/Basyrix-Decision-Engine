// GENERATED FILE -- do not edit by hand.
//
// Extracted from the SecurityBaselines repository by scripts/build-baselines.mjs. Re-run it
// (`npm run baselines:build -- --source <path to SecurityBaselines>`) after the source repo
// changes; `--check` fails when this file no longer matches the source, which is what makes
// catalog drift detectable instead of invisible.
//
// Facts only. Severity, which posture policy an item backs, and control mappings are hand-held
// judgments and live in baselines.ts, so regenerating can never rewrite a signed-off decision.
//
// Source repo:   github.com/murtazaraj786/SecurityBaselines
// Source commit: 550dc4646f05d8a483dde225a3a5de9e1cb59822
// Items:         183 (intune 114, mdca 39, mde 12, mdo 8, purview 10)

import type { GeneratedBaselineItem } from "./baselines";

export const GENERATED_AT_SOURCE_COMMIT = "550dc4646f05d8a483dde225a3a5de9e1cb59822";

export const GENERATED_BASELINE_ITEMS: GeneratedBaselineItem[] = [
  {
    "id": "intune.byod.appprotection.android-byod-app-protection",
    "product": "intune",
    "platform": "byod",
    "category": "App protection policy",
    "area": null,
    "name": "Android - Baseline - BYOD - App Protection",
    "description": "App protection policy for byod.",
    "scope": null,
    "baseline_version": null,
    "enforcement": "intune_app_protection",
    "graph_type": "androidManagedAppProtection",
    "settings_count": null,
    "sources": [],
    "source": {
      "path": "INTUNE/BYOD/AppProtection/Android - Baseline - BYOD - App Protection.json",
      "bytes": 48151,
      "sha256": "7ea89688c23b79a8d4bdd5ccdfad77f7ce03e079bcd5af47a9a06bd957b91cc1"
    }
  },
  {
    "id": "intune.byod.appprotection.ios-byod-app-protection",
    "product": "intune",
    "platform": "byod",
    "category": "App protection policy",
    "area": null,
    "name": "iOS - Baseline - BYOD - App Protection",
    "description": "App protection policy for byod.",
    "scope": null,
    "baseline_version": null,
    "enforcement": "intune_app_protection",
    "graph_type": "iosManagedAppProtection",
    "settings_count": null,
    "sources": [],
    "source": {
      "path": "INTUNE/BYOD/AppProtection/iOS - Baseline - BYOD - App Protection.json",
      "bytes": 47111,
      "sha256": "4b4609140a1c6c1181cdd5293ffda36de98185f551ee61ee8de5ca0ad927bc08"
    }
  },
  {
    "id": "intune.macos.compliancepolicies.macos-compliance-u-device-health",
    "product": "intune",
    "platform": "macos",
    "category": "Compliance policy",
    "area": "Compliance",
    "name": "MacOS - OIB - Compliance - U - Device Health",
    "description": "Compliance policy for macos, covering compliance, user-scoped.",
    "scope": "user",
    "baseline_version": "1.0",
    "enforcement": "intune_compliance_policy",
    "graph_type": "macOSCompliancePolicy",
    "settings_count": null,
    "sources": [],
    "source": {
      "path": "INTUNE/MACOS/IntuneManagement/CompliancePolicies/MacOS - OIB - Compliance - U - Device Health - v1.0.json",
      "bytes": 22168,
      "sha256": "3101579f71ded328d9d92977e554fda1ae5fb82bc145095b4ac90c842ab80079"
    }
  },
  {
    "id": "intune.macos.compliancepolicies.macos-compliance-u-device-security",
    "product": "intune",
    "platform": "macos",
    "category": "Compliance policy",
    "area": "Compliance",
    "name": "MacOS - OIB - Compliance - U - Device Security",
    "description": "Compliance policy for macos, covering compliance, user-scoped.",
    "scope": "user",
    "baseline_version": "1.0",
    "enforcement": "intune_compliance_policy",
    "graph_type": "macOSCompliancePolicy",
    "settings_count": null,
    "sources": [],
    "source": {
      "path": "INTUNE/MACOS/IntuneManagement/CompliancePolicies/MacOS - OIB - Compliance - U - Device Security - v1.0.json",
      "bytes": 22212,
      "sha256": "870d5c16434ae5fb4a00c4c3233be5282d6f691fb992b91df19fd8f05c40e7d1"
    }
  },
  {
    "id": "intune.macos.compliancepolicies.macos-compliance-u-password",
    "product": "intune",
    "platform": "macos",
    "category": "Compliance policy",
    "area": "Compliance",
    "name": "MacOS - OIB - Compliance - U - Password",
    "description": "Compliance policy for macos, covering compliance, user-scoped.",
    "scope": "user",
    "baseline_version": "1.0",
    "enforcement": "intune_compliance_policy",
    "graph_type": "macOSCompliancePolicy",
    "settings_count": null,
    "sources": [],
    "source": {
      "path": "INTUNE/MACOS/IntuneManagement/CompliancePolicies/MacOS - OIB - Compliance - U - Password - v1.0.json",
      "bytes": 22132,
      "sha256": "62d45028562771843e232290d2622228cef1b655273c15805b7d89f5714029ba"
    }
  },
  {
    "id": "intune.macos.nativeimport.macos-authentication-d-platform-sso",
    "product": "intune",
    "platform": "macos",
    "category": "Native import profile",
    "area": "Authentication",
    "name": "MacOS - OIB - Authentication - D - Platform SSO",
    "description": "Native import profile for macos, covering authentication, device-scoped, 1 setting.",
    "scope": "device",
    "baseline_version": "1.0",
    "enforcement": "intune_profile",
    "graph_type": null,
    "settings_count": 1,
    "sources": [],
    "source": {
      "path": "INTUNE/MACOS/NativeImport/MacOS - OIB - Authentication - D - Platform SSO - v1.0.json",
      "bytes": 18612,
      "sha256": "1f2e3df4960b3ad66bca25ef85e7a563b1690d8f452e323638f850f66110a8fd"
    }
  },
  {
    "id": "intune.macos.nativeimport.macos-defender-antivirus-d-antivirus-configuration",
    "product": "intune",
    "platform": "macos",
    "category": "Native import profile",
    "area": "Defender Antivirus",
    "name": "MacOS - OIB - Defender Antivirus - D - Antivirus Configuration",
    "description": "NOTE: This policy requires deployment of the Defender application and a valid Defender for Endpoint P1/P2 or Defender for Business license: https://learn.microsoft.com/en-us/defender-endpoint/mac-install-with-intune",
    "scope": "device",
    "baseline_version": "1.0",
    "enforcement": "intune_profile",
    "graph_type": null,
    "settings_count": 19,
    "sources": [],
    "source": {
      "path": "INTUNE/MACOS/NativeImport/MacOS - OIB - Defender Antivirus - D - Antivirus Configuration - v1.0.json",
      "bytes": 15080,
      "sha256": "15931f456a9ba255ae6a92d34bf29fa541007358988810ff82322833e1f89238"
    }
  },
  {
    "id": "intune.macos.nativeimport.macos-defender-antivirus-d-mde-configuration",
    "product": "intune",
    "platform": "macos",
    "category": "Native import profile",
    "area": "Defender Antivirus",
    "name": "MacOS - OIB - Defender Antivirus - D - MDE Configuration",
    "description": "NOTE: This policy requires deployment of the Defender application and a valid Defender for Endpoint P1/P2 or Defender for Business license: https://learn.microsoft.com/en-us/defender-endpoint/mac-install-with-intune",
    "scope": "device",
    "baseline_version": "1.0",
    "enforcement": "intune_profile",
    "graph_type": null,
    "settings_count": 6,
    "sources": [],
    "source": {
      "path": "INTUNE/MACOS/NativeImport/MacOS - OIB - Defender Antivirus - D - MDE Configuration - v1.0.json",
      "bytes": 49151,
      "sha256": "1735de9c46d7f907e80c8623cf134e203ff5dcde2713116c1d37c63d78a51d27"
    }
  },
  {
    "id": "intune.macos.nativeimport.macos-device-security-d-accounts-and-login",
    "product": "intune",
    "platform": "macos",
    "category": "Native import profile",
    "area": "Device Security",
    "name": "MacOS - OIB - Device Security - D - Accounts and Login",
    "description": "Native import profile for macos, covering device security, device-scoped, 3 settings.",
    "scope": "device",
    "baseline_version": "1.0",
    "enforcement": "intune_profile",
    "graph_type": null,
    "settings_count": 3,
    "sources": [],
    "source": {
      "path": "INTUNE/MACOS/NativeImport/MacOS - OIB - Device Security - D - Accounts and Login - v1.0.json",
      "bytes": 4699,
      "sha256": "4dd1bd3e6b338727d5810ba4d89deb1a9764a7188f6bc01eb99327d166779cd7"
    }
  },
  {
    "id": "intune.macos.nativeimport.macos-device-security-d-restrictions",
    "product": "intune",
    "platform": "macos",
    "category": "Native import profile",
    "area": "Device Security",
    "name": "MacOS - OIB - Device Security - D - Restrictions",
    "description": "Native import profile for macos, covering device security, device-scoped, 2 settings.",
    "scope": "device",
    "baseline_version": "1.0",
    "enforcement": "intune_profile",
    "graph_type": null,
    "settings_count": 2,
    "sources": [],
    "source": {
      "path": "INTUNE/MACOS/NativeImport/MacOS - OIB - Device Security - D - Restrictions - v1.0.json",
      "bytes": 23467,
      "sha256": "7c548155c21bc895abf0779d99e35d480c938dc920d4d76a8ba454f759a56312"
    }
  },
  {
    "id": "intune.macos.nativeimport.macos-disk-encryption-d-filevault",
    "product": "intune",
    "platform": "macos",
    "category": "Native import profile",
    "area": "Disk Encryption",
    "name": "MacOS - OIB - Disk Encryption - D - FileVault",
    "description": "Native import profile for macos, covering disk encryption, device-scoped, 3 settings.",
    "scope": "device",
    "baseline_version": "1.0",
    "enforcement": "intune_profile",
    "graph_type": null,
    "settings_count": 3,
    "sources": [],
    "source": {
      "path": "INTUNE/MACOS/NativeImport/MacOS - OIB - Disk Encryption - D - FileVault - v1.0.json",
      "bytes": 5034,
      "sha256": "483aaba6ae8c7c5b38c22502f6068d964c98ebc48277f8dc0cf2f13c79732e0e"
    }
  },
  {
    "id": "intune.macos.nativeimport.macos-firewall-d-gatekeeper",
    "product": "intune",
    "platform": "macos",
    "category": "Native import profile",
    "area": "Firewall",
    "name": "MacOS - OIB - Firewall - D - Gatekeeper",
    "description": "Native import profile for macos, covering firewall, device-scoped, 2 settings.",
    "scope": "device",
    "baseline_version": "1.0",
    "enforcement": "intune_profile",
    "graph_type": null,
    "settings_count": 2,
    "sources": [],
    "source": {
      "path": "INTUNE/MACOS/NativeImport/MacOS - OIB - Firewall - D - Gatekeeper - v1.0.json",
      "bytes": 5384,
      "sha256": "939d997ee65dd783275f3c89bce511be2fa79e73bec037a1d30bc27a645f157a"
    }
  },
  {
    "id": "intune.macos.nativeimport.macos-microsoft-autoupdate-d-mau-configuration",
    "product": "intune",
    "platform": "macos",
    "category": "Native import profile",
    "area": "Microsoft AutoUpdate",
    "name": "MacOS - OIB - Microsoft AutoUpdate - D - MAU Configuration",
    "description": "Native import profile for macos, covering microsoft autoupdate, device-scoped, 12 settings.",
    "scope": "device",
    "baseline_version": "1.0",
    "enforcement": "intune_profile",
    "graph_type": null,
    "settings_count": 12,
    "sources": [],
    "source": {
      "path": "INTUNE/MACOS/NativeImport/MacOS - OIB - Microsoft AutoUpdate - D - MAU Configuration - v1.0.json",
      "bytes": 9349,
      "sha256": "3d82b9f2a58cf4a0fb5ddb4b5e47721ae877094612bb16f8d41ff0c1ae3f7c94"
    }
  },
  {
    "id": "intune.macos.nativeimport.macos-microsoft-edge-d-password-management",
    "product": "intune",
    "platform": "macos",
    "category": "Native import profile",
    "area": "Microsoft Edge",
    "name": "MacOS - OIB - Microsoft Edge - D - Password Management",
    "description": "Native import profile for macos, covering microsoft edge, device-scoped, 3 settings.",
    "scope": "device",
    "baseline_version": "1.0",
    "enforcement": "intune_profile",
    "graph_type": null,
    "settings_count": 3,
    "sources": [],
    "source": {
      "path": "INTUNE/MACOS/NativeImport/MacOS - OIB - Microsoft Edge - D - Password Management - v1.0.json",
      "bytes": 2308,
      "sha256": "f53c6f251844849d969368c011234a04c7ee2dabe4fd2e00769ffd7d321877fd"
    }
  },
  {
    "id": "intune.macos.nativeimport.macos-microsoft-edge-d-security",
    "product": "intune",
    "platform": "macos",
    "category": "Native import profile",
    "area": "Microsoft Edge",
    "name": "MacOS - OIB - Microsoft Edge - D - Security",
    "description": "Native import profile for macos, covering microsoft edge, device-scoped, 29 settings.",
    "scope": "device",
    "baseline_version": "1.0",
    "enforcement": "intune_profile",
    "graph_type": null,
    "settings_count": 29,
    "sources": [],
    "source": {
      "path": "INTUNE/MACOS/NativeImport/MacOS - OIB - Microsoft Edge - D - Security - v1.0.json",
      "bytes": 15866,
      "sha256": "88222309a43104cfd602eb10cfee5843d15036a2fe8184929bacffcec79647cf"
    }
  },
  {
    "id": "intune.macos.nativeimport.macos-microsoft-edge-u-extensions",
    "product": "intune",
    "platform": "macos",
    "category": "Native import profile",
    "area": "Microsoft Edge",
    "name": "MacOS - OIB - Microsoft Edge - U - Extensions",
    "description": "Native import profile for macos, covering microsoft edge, user-scoped, 4 settings.",
    "scope": "user",
    "baseline_version": "1.0",
    "enforcement": "intune_profile",
    "graph_type": null,
    "settings_count": 4,
    "sources": [],
    "source": {
      "path": "INTUNE/MACOS/NativeImport/MacOS - OIB - Microsoft Edge - U - Extensions - v1.0.json",
      "bytes": 3275,
      "sha256": "a5985746a1117445ad38a321f55436bd4c118a06b4ed35825b5a832cad018697"
    }
  },
  {
    "id": "intune.macos.nativeimport.macos-microsoft-edge-u-profiles-sign-in-and-sync",
    "product": "intune",
    "platform": "macos",
    "category": "Native import profile",
    "area": "Microsoft Edge",
    "name": "MacOS - OIB - Microsoft Edge - U - Profiles, Sign-In and Sync",
    "description": "Native import profile for macos, covering microsoft edge, user-scoped, 4 settings.",
    "scope": "user",
    "baseline_version": "1.0",
    "enforcement": "intune_profile",
    "graph_type": null,
    "settings_count": 4,
    "sources": [],
    "source": {
      "path": "INTUNE/MACOS/NativeImport/MacOS - OIB - Microsoft Edge - U - Profiles, Sign-In and Sync - v1.0.json",
      "bytes": 2774,
      "sha256": "25f530f39f648439cef708b6a2f63702a42b67abad404ec11cf75f4fd3416ed7"
    }
  },
  {
    "id": "intune.macos.nativeimport.macos-microsoft-edge-u-updates",
    "product": "intune",
    "platform": "macos",
    "category": "Native import profile",
    "area": "Microsoft Edge",
    "name": "MacOS - OIB - Microsoft Edge - U - Updates",
    "description": "Native import profile for macos, covering microsoft edge, user-scoped, 3 settings.",
    "scope": "user",
    "baseline_version": "1.0",
    "enforcement": "intune_profile",
    "graph_type": null,
    "settings_count": 3,
    "sources": [],
    "source": {
      "path": "INTUNE/MACOS/NativeImport/MacOS - OIB - Microsoft Edge - U - Updates - v1.0.json",
      "bytes": 4632,
      "sha256": "531ef05506216b3c70a19958806d9d45f1fef4448c3e44f7fe2ffadc6025856d"
    }
  },
  {
    "id": "intune.macos.nativeimport.macos-microsoft-office-d-office-configuration",
    "product": "intune",
    "platform": "macos",
    "category": "Native import profile",
    "area": "Microsoft Office",
    "name": "MacOS - OIB - Microsoft Office - D - Office Configuration",
    "description": "Native import profile for macos, covering microsoft office, device-scoped, 3 settings.",
    "scope": "device",
    "baseline_version": "1.0",
    "enforcement": "intune_profile",
    "graph_type": null,
    "settings_count": 3,
    "sources": [],
    "source": {
      "path": "INTUNE/MACOS/NativeImport/MacOS - OIB - Microsoft Office - D - Office Configuration - v1.0.json",
      "bytes": 4696,
      "sha256": "c68bbf42aec186acdc366b6fbd2749a38c82713c2c5183aee192ccb79c084bb4"
    }
  },
  {
    "id": "intune.macos.nativeimport.macos-microsoft-onedrive-d-service-and-access",
    "product": "intune",
    "platform": "macos",
    "category": "Native import profile",
    "area": "Microsoft OneDrive",
    "name": "MacOS - OIB - Microsoft OneDrive - D - Service and Access",
    "description": "Native import profile for macos, covering microsoft onedrive, device-scoped, 3 settings.",
    "scope": "device",
    "baseline_version": "1.0",
    "enforcement": "intune_profile",
    "graph_type": null,
    "settings_count": 3,
    "sources": [],
    "source": {
      "path": "INTUNE/MACOS/NativeImport/MacOS - OIB - Microsoft OneDrive - D - Service and Access - v1.0.json",
      "bytes": 14630,
      "sha256": "58a1bfaf8d778ad761236c2f3a17e13df630928a290aa0588ce5428d67599b70"
    }
  },
  {
    "id": "intune.macos.nativeimport.macos-microsoft-onedrive-u-known-folder-move",
    "product": "intune",
    "platform": "macos",
    "category": "Native import profile",
    "area": "Microsoft OneDrive",
    "name": "MacOS - OIB - Microsoft OneDrive - U - Known Folder Move",
    "description": "Native import profile for macos, covering microsoft onedrive, user-scoped, 15 settings.",
    "scope": "user",
    "baseline_version": "1.0",
    "enforcement": "intune_profile",
    "graph_type": null,
    "settings_count": 15,
    "sources": [],
    "source": {
      "path": "INTUNE/MACOS/NativeImport/MacOS - OIB - Microsoft OneDrive - U - Known Folder Move - v1.0.json",
      "bytes": 9107,
      "sha256": "fc482146366e4c73eeecdcc3690ed2ba9c9cac07b81fefbc5b71ac72482b8c31"
    }
  },
  {
    "id": "intune.macos.nativeimport.macos-updates-d-update-configuration",
    "product": "intune",
    "platform": "macos",
    "category": "Native import profile",
    "area": "Updates",
    "name": "MacOS - OIB - Updates - D - Update Configuration",
    "description": "Native import profile for macos, covering updates, device-scoped, 1 setting.",
    "scope": "device",
    "baseline_version": "1.0",
    "enforcement": "intune_profile",
    "graph_type": null,
    "settings_count": 1,
    "sources": [],
    "source": {
      "path": "INTUNE/MACOS/NativeImport/MacOS - OIB - Updates - D - Update Configuration - v1.0.json",
      "bytes": 4951,
      "sha256": "1fb4d31132da55840f731569c2e5d7bdf529d6c3912e77367e710731323ba0b9"
    }
  },
  {
    "id": "intune.macos.settingscatalog.macos-authentication-d-platform-sso",
    "product": "intune",
    "platform": "macos",
    "category": "Settings catalog profile",
    "area": "Authentication",
    "name": "MacOS - OIB - Authentication - D - Platform SSO",
    "description": "Settings catalog profile for macos, covering authentication, device-scoped, 1 setting.",
    "scope": "device",
    "baseline_version": "1.0",
    "enforcement": "intune_profile",
    "graph_type": "deviceManagementConfigurationPolicy",
    "settings_count": 1,
    "sources": [],
    "source": {
      "path": "INTUNE/MACOS/IntuneManagement/SettingsCatalog/MacOS - OIB - Authentication - D - Platform SSO - v1.0.json",
      "bytes": 164644,
      "sha256": "91887adeaa452c756e1dd1ab51cc2dce484fede1e1e6a9a6235f7aa79ea5a64a"
    }
  },
  {
    "id": "intune.macos.settingscatalog.macos-defender-antivirus-d-antivirus-configuration",
    "product": "intune",
    "platform": "macos",
    "category": "Settings catalog profile",
    "area": "Defender Antivirus",
    "name": "MacOS - OIB - Defender Antivirus - D - Antivirus Configuration",
    "description": "NOTE: This policy requires deployment of the Defender application and a valid Defender for Endpoint P1/P2 or Defender for Business license: https://learn.microsoft.com/en-us/defender-endpoint/mac-install-with-intune",
    "scope": "device",
    "baseline_version": "1.0",
    "enforcement": "intune_profile",
    "graph_type": "deviceManagementConfigurationPolicy",
    "settings_count": 19,
    "sources": [],
    "source": {
      "path": "INTUNE/MACOS/IntuneManagement/SettingsCatalog/MacOS - OIB - Defender Antivirus - D - Antivirus Configuration - v1.0.json",
      "bytes": 134396,
      "sha256": "4714031399f5ea7da11295e5521a4969a4bbf8d636f14e0d0616d5ee5ac628e2"
    }
  },
  {
    "id": "intune.macos.settingscatalog.macos-defender-antivirus-d-mde-configuration",
    "product": "intune",
    "platform": "macos",
    "category": "Settings catalog profile",
    "area": "Defender Antivirus",
    "name": "MacOS - OIB - Defender Antivirus - D - MDE Configuration",
    "description": "NOTE: This policy requires deployment of the Defender application and a valid Defender for Endpoint P1/P2 or Defender for Business license: https://learn.microsoft.com/en-us/defender-endpoint/mac-install-with-intune",
    "scope": "device",
    "baseline_version": "1.0",
    "enforcement": "intune_profile",
    "graph_type": "deviceManagementConfigurationPolicy",
    "settings_count": 6,
    "sources": [],
    "source": {
      "path": "INTUNE/MACOS/IntuneManagement/SettingsCatalog/MacOS - OIB - Defender Antivirus - D - MDE Configuration - v1.0.json",
      "bytes": 438194,
      "sha256": "d4662a3abb61b1ab2f6bd9c2ed00d32648968bc948f150d71c984631786272e8"
    }
  },
  {
    "id": "intune.macos.settingscatalog.macos-device-security-d-accounts-and-login",
    "product": "intune",
    "platform": "macos",
    "category": "Settings catalog profile",
    "area": "Device Security",
    "name": "MacOS - OIB - Device Security - D - Accounts and Login",
    "description": "Settings catalog profile for macos, covering device security, device-scoped, 3 settings.",
    "scope": "device",
    "baseline_version": "1.0",
    "enforcement": "intune_profile",
    "graph_type": "deviceManagementConfigurationPolicy",
    "settings_count": 3,
    "sources": [],
    "source": {
      "path": "INTUNE/MACOS/IntuneManagement/SettingsCatalog/MacOS - OIB - Device Security - D - Accounts and Login - v1.0.json",
      "bytes": 48536,
      "sha256": "eb78f9c0219da881f7f4ef64b3fc46b5129d0c7cdf37ed2686df688eaf9f00d3"
    }
  },
  {
    "id": "intune.macos.settingscatalog.macos-device-security-d-restrictions",
    "product": "intune",
    "platform": "macos",
    "category": "Settings catalog profile",
    "area": "Device Security",
    "name": "MacOS - OIB - Device Security - D - Restrictions",
    "description": "Settings catalog profile for macos, covering device security, device-scoped, 2 settings.",
    "scope": "device",
    "baseline_version": "1.0",
    "enforcement": "intune_profile",
    "graph_type": "deviceManagementConfigurationPolicy",
    "settings_count": 2,
    "sources": [],
    "source": {
      "path": "INTUNE/MACOS/IntuneManagement/SettingsCatalog/MacOS - OIB - Device Security - D - Restrictions - v1.0.json",
      "bytes": 196902,
      "sha256": "eb711cccc3244a0e4c26969bbdc33e68042272ae4b2863e81ed507418b604bc2"
    }
  },
  {
    "id": "intune.macos.settingscatalog.macos-disk-encryption-d-filevault",
    "product": "intune",
    "platform": "macos",
    "category": "Settings catalog profile",
    "area": "Disk Encryption",
    "name": "MacOS - OIB - Disk Encryption - D - FileVault",
    "description": "Settings catalog profile for macos, covering disk encryption, device-scoped, 3 settings.",
    "scope": "device",
    "baseline_version": "1.0",
    "enforcement": "intune_profile",
    "graph_type": "deviceManagementConfigurationPolicy",
    "settings_count": 3,
    "sources": [],
    "source": {
      "path": "INTUNE/MACOS/IntuneManagement/SettingsCatalog/MacOS - OIB - Disk Encryption - D - FileVault - v1.0.json",
      "bytes": 49206,
      "sha256": "ff77d38c29e842044f650c42cca8ead1de3b7b1dba170bc8b6d81f76f421612d"
    }
  },
  {
    "id": "intune.macos.settingscatalog.macos-firewall-d-gatekeeper",
    "product": "intune",
    "platform": "macos",
    "category": "Settings catalog profile",
    "area": "Firewall",
    "name": "MacOS - OIB - Firewall - D - Gatekeeper",
    "description": "Settings catalog profile for macos, covering firewall, device-scoped, 2 settings.",
    "scope": "device",
    "baseline_version": "1.0",
    "enforcement": "intune_profile",
    "graph_type": "deviceManagementConfigurationPolicy",
    "settings_count": 2,
    "sources": [],
    "source": {
      "path": "INTUNE/MACOS/IntuneManagement/SettingsCatalog/MacOS - OIB - Firewall - D - Gatekeeper - v1.0.json",
      "bytes": 53374,
      "sha256": "38fd81022a6fc7ce6d0787e7a8c7f0148a3527b0fe9974c021f32dde1df60b79"
    }
  },
  {
    "id": "intune.macos.settingscatalog.macos-microsoft-autoupdate-d-mau-configuration",
    "product": "intune",
    "platform": "macos",
    "category": "Settings catalog profile",
    "area": "Microsoft AutoUpdate",
    "name": "MacOS - OIB - Microsoft AutoUpdate - D - MAU Configuration",
    "description": "Settings catalog profile for macos, covering microsoft autoupdate, device-scoped, 12 settings.",
    "scope": "device",
    "baseline_version": "1.0",
    "enforcement": "intune_profile",
    "graph_type": "deviceManagementConfigurationPolicy",
    "settings_count": 12,
    "sources": [],
    "source": {
      "path": "INTUNE/MACOS/IntuneManagement/SettingsCatalog/MacOS - OIB - Microsoft AutoUpdate - D - MAU Configuration - v1.0.json",
      "bytes": 88080,
      "sha256": "3c7d47befc1927c823b0c5113ec5afbae21fb905fec91650738b7a556e78fef3"
    }
  },
  {
    "id": "intune.macos.settingscatalog.macos-microsoft-edge-d-password-management",
    "product": "intune",
    "platform": "macos",
    "category": "Settings catalog profile",
    "area": "Microsoft Edge",
    "name": "MacOS - OIB - Microsoft Edge - D - Password Management",
    "description": "Settings catalog profile for macos, covering microsoft edge, device-scoped, 3 settings.",
    "scope": "device",
    "baseline_version": "1.0",
    "enforcement": "intune_profile",
    "graph_type": "deviceManagementConfigurationPolicy",
    "settings_count": 3,
    "sources": [],
    "source": {
      "path": "INTUNE/MACOS/IntuneManagement/SettingsCatalog/MacOS - OIB - Microsoft Edge - D - Password Management - v1.0.json",
      "bytes": 26714,
      "sha256": "bde4c165814823e909ee80ee1c1074593d0c17c0f1d7fe33e7abb4a2a1f608ed"
    }
  },
  {
    "id": "intune.macos.settingscatalog.macos-microsoft-edge-d-security",
    "product": "intune",
    "platform": "macos",
    "category": "Settings catalog profile",
    "area": "Microsoft Edge",
    "name": "MacOS - OIB - Microsoft Edge - D - Security",
    "description": "Settings catalog profile for macos, covering microsoft edge, device-scoped, 29 settings.",
    "scope": "device",
    "baseline_version": "1.0",
    "enforcement": "intune_profile",
    "graph_type": "deviceManagementConfigurationPolicy",
    "settings_count": 29,
    "sources": [],
    "source": {
      "path": "INTUNE/MACOS/IntuneManagement/SettingsCatalog/MacOS - OIB - Microsoft Edge - D - Security - v1.0.json",
      "bytes": 149586,
      "sha256": "e9c2be7209bebc99f87ff5768d986554fa8d6871afcce4355a48dbe36353d3d4"
    }
  },
  {
    "id": "intune.macos.settingscatalog.macos-microsoft-edge-u-extensions",
    "product": "intune",
    "platform": "macos",
    "category": "Settings catalog profile",
    "area": "Microsoft Edge",
    "name": "MacOS - OIB - Microsoft Edge - U - Extensions",
    "description": "Settings catalog profile for macos, covering microsoft edge, user-scoped, 4 settings.",
    "scope": "user",
    "baseline_version": "1.0",
    "enforcement": "intune_profile",
    "graph_type": "deviceManagementConfigurationPolicy",
    "settings_count": 4,
    "sources": [],
    "source": {
      "path": "INTUNE/MACOS/IntuneManagement/SettingsCatalog/MacOS - OIB - Microsoft Edge - U - Extensions - v1.0.json",
      "bytes": 32772,
      "sha256": "09d66561a9e1227e035be31138ab21119528c46bc671c21852aaaafd873cf303"
    }
  },
  {
    "id": "intune.macos.settingscatalog.macos-microsoft-edge-u-profiles-sign-in-and-sync",
    "product": "intune",
    "platform": "macos",
    "category": "Settings catalog profile",
    "area": "Microsoft Edge",
    "name": "MacOS - OIB - Microsoft Edge - U - Profiles, Sign-In and Sync",
    "description": "Settings catalog profile for macos, covering microsoft edge, user-scoped, 4 settings.",
    "scope": "user",
    "baseline_version": "1.0",
    "enforcement": "intune_profile",
    "graph_type": "deviceManagementConfigurationPolicy",
    "settings_count": 4,
    "sources": [],
    "source": {
      "path": "INTUNE/MACOS/IntuneManagement/SettingsCatalog/MacOS - OIB - Microsoft Edge - U - Profiles, Sign-In and Sync - v1.0.json",
      "bytes": 31356,
      "sha256": "dbc6a554be1f3f481e1c181c850d431b1c2e310929600e4e1a973f18652b9aed"
    }
  },
  {
    "id": "intune.macos.settingscatalog.macos-microsoft-edge-u-updates",
    "product": "intune",
    "platform": "macos",
    "category": "Settings catalog profile",
    "area": "Microsoft Edge",
    "name": "MacOS - OIB - Microsoft Edge - U - Updates",
    "description": "Settings catalog profile for macos, covering microsoft edge, user-scoped, 3 settings.",
    "scope": "user",
    "baseline_version": "1.0",
    "enforcement": "intune_profile",
    "graph_type": "deviceManagementConfigurationPolicy",
    "settings_count": 3,
    "sources": [],
    "source": {
      "path": "INTUNE/MACOS/IntuneManagement/SettingsCatalog/MacOS - OIB - Microsoft Edge - U - Updates - v1.0.json",
      "bytes": 47040,
      "sha256": "9ce428dc2c87da42dd810804142d6f79c042e609c481e58f63c62da0c23aa07a"
    }
  },
  {
    "id": "intune.macos.settingscatalog.macos-microsoft-office-d-office-configuration",
    "product": "intune",
    "platform": "macos",
    "category": "Settings catalog profile",
    "area": "Microsoft Office",
    "name": "MacOS - OIB - Microsoft Office - D - Office Configuration",
    "description": "Settings catalog profile for macos, covering microsoft office, device-scoped, 3 settings.",
    "scope": "device",
    "baseline_version": "1.0",
    "enforcement": "intune_profile",
    "graph_type": "deviceManagementConfigurationPolicy",
    "settings_count": 3,
    "sources": [],
    "source": {
      "path": "INTUNE/MACOS/IntuneManagement/SettingsCatalog/MacOS - OIB - Microsoft Office - D - Office Configuration - v1.0.json",
      "bytes": 46312,
      "sha256": "df0ef779f7a64ae71e7bdc8529d5dcd493a1c1868458914132ca1f62d8bb8c78"
    }
  },
  {
    "id": "intune.macos.settingscatalog.macos-microsoft-onedrive-d-service-and-access",
    "product": "intune",
    "platform": "macos",
    "category": "Settings catalog profile",
    "area": "Microsoft OneDrive",
    "name": "MacOS - OIB - Microsoft OneDrive - D - Service and Access",
    "description": "Settings catalog profile for macos, covering microsoft onedrive, device-scoped, 3 settings.",
    "scope": "device",
    "baseline_version": "1.0",
    "enforcement": "intune_profile",
    "graph_type": "deviceManagementConfigurationPolicy",
    "settings_count": 3,
    "sources": [],
    "source": {
      "path": "INTUNE/MACOS/IntuneManagement/SettingsCatalog/MacOS - OIB - Microsoft OneDrive - D - Service and Access - v1.0.json",
      "bytes": 136026,
      "sha256": "d9132581112e3256bc14d3ce5e1aa9bc6ddb5599cae61362c36f3d4370784e61"
    }
  },
  {
    "id": "intune.macos.settingscatalog.macos-microsoft-onedrive-u-known-folder-move",
    "product": "intune",
    "platform": "macos",
    "category": "Settings catalog profile",
    "area": "Microsoft OneDrive",
    "name": "MacOS - OIB - Microsoft OneDrive - U - Known Folder Move",
    "description": "Settings catalog profile for macos, covering microsoft onedrive, user-scoped, 15 settings.",
    "scope": "user",
    "baseline_version": "1.0",
    "enforcement": "intune_profile",
    "graph_type": "deviceManagementConfigurationPolicy",
    "settings_count": 15,
    "sources": [],
    "source": {
      "path": "INTUNE/MACOS/IntuneManagement/SettingsCatalog/MacOS - OIB - Microsoft OneDrive - U - Known Folder Move - v1.0.json",
      "bytes": 85346,
      "sha256": "8b8ca65f9d04b7e5c643837bb24d364c5d947b4f0e51eb4375d3ac201ef023e8"
    }
  },
  {
    "id": "intune.macos.settingscatalog.macos-updates-d-update-configuration",
    "product": "intune",
    "platform": "macos",
    "category": "Settings catalog profile",
    "area": "Updates",
    "name": "MacOS - OIB - Updates - D - Update Configuration",
    "description": "Settings catalog profile for macos, covering updates, device-scoped, 1 setting.",
    "scope": "device",
    "baseline_version": "1.0",
    "enforcement": "intune_profile",
    "graph_type": "deviceManagementConfigurationPolicy",
    "settings_count": 1,
    "sources": [],
    "source": {
      "path": "INTUNE/MACOS/IntuneManagement/SettingsCatalog/MacOS - OIB - Updates - D - Update Configuration - v1.0.json",
      "bytes": 48090,
      "sha256": "cabc6f52b36cde341866381503d6d1cef72b8b3381e9d58042631ebb4fa540ae"
    }
  },
  {
    "id": "intune.windows.compliancepolicies.win-compliance-u-defender-for-endpoint",
    "product": "intune",
    "platform": "windows",
    "category": "Compliance policy",
    "area": "Compliance",
    "name": "Win - OIB - Compliance - U - Defender for Endpoint",
    "description": "Compliance policy for windows, covering compliance, user-scoped.",
    "scope": "user",
    "baseline_version": "3.1",
    "enforcement": "intune_compliance_policy",
    "graph_type": "windows10CompliancePolicy",
    "settings_count": null,
    "sources": [],
    "source": {
      "path": "INTUNE/WINDOWS/IntuneManagement/CompliancePolicies/Win - OIB - Compliance - U - Defender for Endpoint - v3.1.json",
      "bytes": 23282,
      "sha256": "1d03807ffe8183f159d8b42cf6d82f491e8002a1cc5cddb9addb62997b0ca077"
    }
  },
  {
    "id": "intune.windows.compliancepolicies.win-compliance-u-device-health",
    "product": "intune",
    "platform": "windows",
    "category": "Compliance policy",
    "area": "Compliance",
    "name": "Win - OIB - Compliance - U - Device Health",
    "description": "Compliance policy for windows, covering compliance, user-scoped.",
    "scope": "user",
    "baseline_version": "3.1",
    "enforcement": "intune_compliance_policy",
    "graph_type": "windows10CompliancePolicy",
    "settings_count": null,
    "sources": [],
    "source": {
      "path": "INTUNE/WINDOWS/IntuneManagement/CompliancePolicies/Win - OIB - Compliance - U - Device Health - v3.1.json",
      "bytes": 23268,
      "sha256": "c2b62b0c7b9ce032d7c02442ea010bfd855c41c9c80d9f4a39e679253a3ad98b"
    }
  },
  {
    "id": "intune.windows.compliancepolicies.win-compliance-u-device-security",
    "product": "intune",
    "platform": "windows",
    "category": "Compliance policy",
    "area": "Compliance",
    "name": "Win - OIB - Compliance - U - Device Security",
    "description": "Compliance policy for windows, covering compliance, user-scoped.",
    "scope": "user",
    "baseline_version": "3.1",
    "enforcement": "intune_compliance_policy",
    "graph_type": "windows10CompliancePolicy",
    "settings_count": null,
    "sources": [],
    "source": {
      "path": "INTUNE/WINDOWS/IntuneManagement/CompliancePolicies/Win - OIB - Compliance - U - Device Security - v3.1.json",
      "bytes": 23268,
      "sha256": "d973566e6e1251f3df41f59565174488aed1ac9d0f2379780d2abaf87744b044"
    }
  },
  {
    "id": "intune.windows.compliancepolicies.win-compliance-u-password",
    "product": "intune",
    "platform": "windows",
    "category": "Compliance policy",
    "area": "Compliance",
    "name": "Win - OIB - Compliance - U - Password",
    "description": "Compliance policy for windows, covering compliance, user-scoped.",
    "scope": "user",
    "baseline_version": "3.1",
    "enforcement": "intune_compliance_policy",
    "graph_type": "windows10CompliancePolicy",
    "settings_count": null,
    "sources": [],
    "source": {
      "path": "INTUNE/WINDOWS/IntuneManagement/CompliancePolicies/Win - OIB - Compliance - U - Password - v3.1.json",
      "bytes": 23236,
      "sha256": "c257a3d108d13fc201ac419b63299301545271d1d143df8c76c78fae4435ec22"
    }
  },
  {
    "id": "intune.windows.deviceconfiguration.win-tp-health-monitoring-d-endpoint-analytics",
    "product": "intune",
    "platform": "windows",
    "category": "Device configuration profile",
    "area": "TP - Health Monitoring",
    "name": "Win - OIB - TP - Health Monitoring - D - Endpoint Analytics",
    "description": "Device configuration profile for windows, covering tp - health monitoring, device-scoped.",
    "scope": "device",
    "baseline_version": "3.4",
    "enforcement": "intune_profile",
    "graph_type": "windowsHealthMonitoringConfiguration",
    "settings_count": null,
    "sources": [],
    "source": {
      "path": "INTUNE/WINDOWS/IntuneManagement/DeviceConfiguration/Win - OIB - TP - Health Monitoring - D - Endpoint Analytics - v3.4.json",
      "bytes": 14280,
      "sha256": "6f316772b9184643bcdbf425dc0c49854ea6c515f77cbd698defe9d114a74979"
    }
  },
  {
    "id": "intune.windows.driverupdateprofiles.win-wufb-drivers-ring-1-pilot",
    "product": "intune",
    "platform": "windows",
    "category": "Driver update profile",
    "area": null,
    "name": "Win - OIB - WUfB Drivers - Ring 1 - Pilot",
    "description": "Driver update profile for windows.",
    "scope": null,
    "baseline_version": "3.0",
    "enforcement": "intune_profile",
    "graph_type": "windowsDriverUpdateProfile",
    "settings_count": null,
    "sources": [],
    "source": {
      "path": "INTUNE/WINDOWS/IntuneManagement/DriverUpdateProfiles/Win - OIB - WUfB Drivers - Ring 1 - Pilot - v3.0.json",
      "bytes": 6636,
      "sha256": "8b6e39e0947a1d7983558cb14ba40674a899d7b7a830af0758b7e964c24db224"
    }
  },
  {
    "id": "intune.windows.driverupdateprofiles.win-wufb-drivers-ring-2-uat",
    "product": "intune",
    "platform": "windows",
    "category": "Driver update profile",
    "area": null,
    "name": "Win - OIB - WUfB Drivers - Ring 2 - UAT",
    "description": "Driver update profile for windows.",
    "scope": null,
    "baseline_version": "3.0",
    "enforcement": "intune_profile",
    "graph_type": "windowsDriverUpdateProfile",
    "settings_count": null,
    "sources": [],
    "source": {
      "path": "INTUNE/WINDOWS/IntuneManagement/DriverUpdateProfiles/Win - OIB - WUfB Drivers - Ring 2 - UAT - v3.0.json",
      "bytes": 6632,
      "sha256": "94e1c2b077aac088d5108d357ecb2136adacc9530b37b7db275cb169fdd1eaa8"
    }
  },
  {
    "id": "intune.windows.driverupdateprofiles.win-wufb-drivers-ring-3-production",
    "product": "intune",
    "platform": "windows",
    "category": "Driver update profile",
    "area": null,
    "name": "Win - OIB - WUfB Drivers - Ring 3 - Production",
    "description": "Driver update profile for windows.",
    "scope": null,
    "baseline_version": "3.0",
    "enforcement": "intune_profile",
    "graph_type": "windowsDriverUpdateProfile",
    "settings_count": null,
    "sources": [],
    "source": {
      "path": "INTUNE/WINDOWS/IntuneManagement/DriverUpdateProfiles/Win - OIB - WUfB Drivers - Ring 3 - Production - v3.0.json",
      "bytes": 6648,
      "sha256": "53fb112f2ab0ae38003888e0bd6d055d4edc002152c46eee1fc72a1b2c78b946"
    }
  },
  {
    "id": "intune.windows.settingscatalog.win-es-attack-surface-reduction-d-asr-rules-audit-mode",
    "product": "intune",
    "platform": "windows",
    "category": "Settings catalog profile",
    "area": "ES - Attack Surface Reduction",
    "name": "Win - OIB - ES - Attack Surface Reduction - D - ASR Rules (Audit Mode)",
    "description": "Settings catalog profile for windows, covering es - attack surface reduction, device-scoped, 2 settings.",
    "scope": "device",
    "baseline_version": "3.1",
    "enforcement": "intune_profile",
    "graph_type": "deviceManagementConfigurationPolicy",
    "settings_count": 2,
    "sources": [],
    "source": {
      "path": "INTUNE/WINDOWS/IntuneManagement/SettingsCatalog/Win - OIB - ES - Attack Surface Reduction - D - ASR Rules (Audit Mode) - v3.1.json",
      "bytes": 108974,
      "sha256": "b4c388e96a970aec00b512465db3c51914c481d2fe24b974103b088e7380d394"
    }
  },
  {
    "id": "intune.windows.settingscatalog.win-es-attack-surface-reduction-d-asr-rules-l2",
    "product": "intune",
    "platform": "windows",
    "category": "Settings catalog profile",
    "area": "ES - Attack Surface Reduction",
    "name": "Win - OIB - ES - Attack Surface Reduction - D - ASR Rules (L2)",
    "description": "DO NOT ASSIGN THIS POLICY WITHOUT VALIDATING VIA AUDIT MODE FIRST! https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-deployment-operationalize",
    "scope": "device",
    "baseline_version": "3.7",
    "enforcement": "intune_profile",
    "graph_type": "deviceManagementConfigurationPolicy",
    "settings_count": 2,
    "sources": [],
    "source": {
      "path": "INTUNE/WINDOWS/IntuneManagement/SettingsCatalog/Win - OIB - ES - Attack Surface Reduction - D - ASR Rules (L2) - v3.7.json",
      "bytes": 48458,
      "sha256": "5f9703ee63fb9ec37e6ac99dec96c99309db160cea1a3147ef1ebae3bb2430f7"
    }
  },
  {
    "id": "intune.windows.settingscatalog.win-es-defender-antivirus-d-av-configuration",
    "product": "intune",
    "platform": "windows",
    "category": "Settings catalog profile",
    "area": "ES - Defender Antivirus",
    "name": "Win - OIB - ES - Defender Antivirus - D - AV Configuration",
    "description": "Settings catalog profile for windows, covering es - defender antivirus, device-scoped, 27 settings.",
    "scope": "device",
    "baseline_version": "3.3",
    "enforcement": "intune_profile",
    "graph_type": "deviceManagementConfigurationPolicy",
    "settings_count": 27,
    "sources": [],
    "source": {
      "path": "INTUNE/WINDOWS/IntuneManagement/SettingsCatalog/Win - OIB - ES - Defender Antivirus - D - AV Configuration - v3.3.json",
      "bytes": 213128,
      "sha256": "d97d7e564f1273319fe5b714b18738aea0a2880e58152089615b91541b8950bd"
    }
  },
  {
    "id": "intune.windows.settingscatalog.win-es-defender-antivirus-d-security-experience",
    "product": "intune",
    "platform": "windows",
    "category": "Settings catalog profile",
    "area": "ES - Defender Antivirus",
    "name": "Win - OIB - ES - Defender Antivirus - D - Security Experience",
    "description": "NOTE: The \"Tamper Protection\" setting requires an active Defender for Endpoint P1/P2 or Defender for Business license. https://learn.microsoft.com/en-us/defender-endpoint/prevent-changes-to-security-settings-with-tamper-protection",
    "scope": "device",
    "baseline_version": "3.3",
    "enforcement": "intune_profile",
    "graph_type": "deviceManagementConfigurationPolicy",
    "settings_count": 4,
    "sources": [],
    "source": {
      "path": "INTUNE/WINDOWS/IntuneManagement/SettingsCatalog/Win - OIB - ES - Defender Antivirus - D - Security Experience - v3.3.json",
      "bytes": 40964,
      "sha256": "1aa6d209b6bf922c115ac8cf12a1b2fcb25292717031b0fb05136f4d629e7185"
    }
  },
  {
    "id": "intune.windows.settingscatalog.win-es-defender-antivirus-updates-ring-1-pilot",
    "product": "intune",
    "platform": "windows",
    "category": "Settings catalog profile",
    "area": null,
    "name": "Win - OIB - ES - Defender Antivirus Updates - Ring 1 - Pilot",
    "description": "Settings catalog profile for windows, 3 settings.",
    "scope": null,
    "baseline_version": "3.4",
    "enforcement": "intune_profile",
    "graph_type": "deviceManagementConfigurationPolicy",
    "settings_count": 3,
    "sources": [],
    "source": {
      "path": "INTUNE/WINDOWS/IntuneManagement/SettingsCatalog/Win - OIB - ES - Defender Antivirus Updates - Ring 1 - Pilot - v3.4.json",
      "bytes": 33306,
      "sha256": "653a6695d7f9222793056a9f869380e36e88429eed8065e161d035c24a2e0424"
    }
  },
  {
    "id": "intune.windows.settingscatalog.win-es-defender-antivirus-updates-ring-2-uat",
    "product": "intune",
    "platform": "windows",
    "category": "Settings catalog profile",
    "area": null,
    "name": "Win - OIB - ES - Defender Antivirus Updates - Ring 2 - UAT",
    "description": "Settings catalog profile for windows, 3 settings.",
    "scope": null,
    "baseline_version": "3.4",
    "enforcement": "intune_profile",
    "graph_type": "deviceManagementConfigurationPolicy",
    "settings_count": 3,
    "sources": [],
    "source": {
      "path": "INTUNE/WINDOWS/IntuneManagement/SettingsCatalog/Win - OIB - ES - Defender Antivirus Updates - Ring 2 - UAT - v3.4.json",
      "bytes": 33304,
      "sha256": "6e058a79c8fbf311f05677a63f3a9b1d68c4bca9a77eb0dc8d3ac07db2dad40f"
    }
  },
  {
    "id": "intune.windows.settingscatalog.win-es-defender-antivirus-updates-ring-3-production",
    "product": "intune",
    "platform": "windows",
    "category": "Settings catalog profile",
    "area": null,
    "name": "Win - OIB - ES - Defender Antivirus Updates - Ring 3 - Production",
    "description": "Settings catalog profile for windows, 3 settings.",
    "scope": null,
    "baseline_version": "3.4",
    "enforcement": "intune_profile",
    "graph_type": "deviceManagementConfigurationPolicy",
    "settings_count": 3,
    "sources": [],
    "source": {
      "path": "INTUNE/WINDOWS/IntuneManagement/SettingsCatalog/Win - OIB - ES - Defender Antivirus Updates - Ring 3 - Production - v3.4.json",
      "bytes": 33318,
      "sha256": "affe1fd7e326280b35e1ae1e945710ebc746f38cbea94bbf9890bf132e76cace"
    }
  },
  {
    "id": "intune.windows.settingscatalog.win-es-encryption-d-bitlocker-os-disk",
    "product": "intune",
    "platform": "windows",
    "category": "Settings catalog profile",
    "area": "ES - Encryption",
    "name": "Win - OIB - ES - Encryption - D - BitLocker (OS Disk)",
    "description": "Settings catalog profile for windows, covering es - encryption, device-scoped, 8 settings.",
    "scope": "device",
    "baseline_version": "3.7",
    "enforcement": "intune_profile",
    "graph_type": "deviceManagementConfigurationPolicy",
    "settings_count": 8,
    "sources": [],
    "source": {
      "path": "INTUNE/WINDOWS/IntuneManagement/SettingsCatalog/Win - OIB - ES - Encryption - D - BitLocker (OS Disk) - v3.7.json",
      "bytes": 66452,
      "sha256": "decf87e74765648945d9d08fa6088fb428b33880952865379e4652548d0dda70"
    }
  },
  {
    "id": "intune.windows.settingscatalog.win-es-encryption-u-personal-data-encryption",
    "product": "intune",
    "platform": "windows",
    "category": "Settings catalog profile",
    "area": "ES - Encryption",
    "name": "Win - OIB - ES - Encryption - U - Personal Data Encryption",
    "description": "NOTE: PDE is only applicable to Windows 11 22H2 or higher, Entra-Joined devices and does not work on Windows Pro/Business SKU's: https://learn.microsoft.com/en-us/windows/security/operating-system-security/data-protection/personal-data-encryption/",
    "scope": "user",
    "baseline_version": "3.4",
    "enforcement": "intune_profile",
    "graph_type": "deviceManagementConfigurationPolicy",
    "settings_count": 1,
    "sources": [],
    "source": {
      "path": "INTUNE/WINDOWS/IntuneManagement/SettingsCatalog/Win - OIB - ES - Encryption - U - Personal Data Encryption - v3.4.json",
      "bytes": 31878,
      "sha256": "70e4efc1626a2d8fac8137cb96ddc2495a125ec7a16a80d30ae1d657eec6771c"
    }
  },
  {
    "id": "intune.windows.settingscatalog.win-es-local-group-membership-d-local-administrators",
    "product": "intune",
    "platform": "windows",
    "category": "Settings catalog profile",
    "area": "ES - Local Group Membership",
    "name": "Win - OIB - ES - Local Group Membership - D - Local Administrators",
    "description": "Settings catalog profile for windows, covering es - local group membership, device-scoped, 1 setting.",
    "scope": "device",
    "baseline_version": "3.7",
    "enforcement": "intune_profile",
    "graph_type": "deviceManagementConfigurationPolicy",
    "settings_count": 1,
    "sources": [],
    "source": {
      "path": "INTUNE/WINDOWS/IntuneManagement/SettingsCatalog/Win - OIB - ES - Local Group Membership - D - Local Administrators - v3.7.json",
      "bytes": 22746,
      "sha256": "6d8c05f3620e1353789cfb770b88d16cb041b9454aca5ad1f8f6758a7b3822d8"
    }
  },
  {
    "id": "intune.windows.settingscatalog.win-es-windows-firewall-d-firewall-configuration",
    "product": "intune",
    "platform": "windows",
    "category": "Settings catalog profile",
    "area": "ES - Windows Firewall",
    "name": "Win - OIB - ES - Windows Firewall - D - Firewall Configuration",
    "description": "Settings catalog profile for windows, covering es - windows firewall, device-scoped, 6 settings.",
    "scope": "device",
    "baseline_version": "3.1",
    "enforcement": "intune_profile",
    "graph_type": "deviceManagementConfigurationPolicy",
    "settings_count": 6,
    "sources": [],
    "source": {
      "path": "INTUNE/WINDOWS/IntuneManagement/SettingsCatalog/Win - OIB - ES - Windows Firewall - D - Firewall Configuration - v3.1.json",
      "bytes": 167568,
      "sha256": "7e22cfb017e7f914efe2fb2cfacf621454399f8868b928459c06accd53cad98c"
    }
  },
  {
    "id": "intune.windows.settingscatalog.win-es-windows-hello-for-business-d-whfb-configuration",
    "product": "intune",
    "platform": "windows",
    "category": "Settings catalog profile",
    "area": "ES - Windows Hello for Business",
    "name": "Win - OIB - ES - Windows Hello for Business - D - WHfB Configuration",
    "description": "Settings catalog profile for windows, covering es - windows hello for business, device-scoped, 2 settings.",
    "scope": "device",
    "baseline_version": "3.2",
    "enforcement": "intune_profile",
    "graph_type": "deviceManagementConfigurationPolicy",
    "settings_count": 2,
    "sources": [],
    "source": {
      "path": "INTUNE/WINDOWS/IntuneManagement/SettingsCatalog/Win - OIB - ES - Windows Hello for Business - D - WHfB Configuration - v3.2.json",
      "bytes": 51444,
      "sha256": "b0223fd4061635abfb122690171d7ce0ec2d3224a085c9d2556d5a24ba6fa9a0"
    }
  },
  {
    "id": "intune.windows.settingscatalog.win-es-windows-laps-d-laps-configuration",
    "product": "intune",
    "platform": "windows",
    "category": "Settings catalog profile",
    "area": "ES - Windows LAPS",
    "name": "Win - OIB - ES - Windows LAPS - D - LAPS Configuration",
    "description": "Settings catalog profile for windows, covering es - windows laps, device-scoped, 5 settings.",
    "scope": "device",
    "baseline_version": "3.1",
    "enforcement": "intune_profile",
    "graph_type": "deviceManagementConfigurationPolicy",
    "settings_count": 5,
    "sources": [],
    "source": {
      "path": "INTUNE/WINDOWS/IntuneManagement/SettingsCatalog/Win - OIB - ES - Windows LAPS - D - LAPS Configuration - v3.1.json",
      "bytes": 48102,
      "sha256": "9dac50a1437ed3ad4e407e35bf5c314b1c05a123c11b1f1bb71292e563f5c30a"
    }
  },
  {
    "id": "intune.windows.settingscatalog.win-es-windows-laps-d-laps-configuration-24h2",
    "product": "intune",
    "platform": "windows",
    "category": "Settings catalog profile",
    "area": "ES - Windows LAPS",
    "name": "Win - OIB - ES - Windows LAPS - D - LAPS Configuration (24H2+)",
    "description": "NOTE: For 24H2+ devices only.",
    "scope": "device",
    "baseline_version": "3.6",
    "enforcement": "intune_profile",
    "graph_type": "deviceManagementConfigurationPolicy",
    "settings_count": 6,
    "sources": [],
    "source": {
      "path": "INTUNE/WINDOWS/IntuneManagement/SettingsCatalog/Win - OIB - ES - Windows LAPS - D - LAPS Configuration (24H2+) - v3.6.json",
      "bytes": 78156,
      "sha256": "357c7a8d2beba8ce819be6b7cf99fa4211a1642f04c06ae74b9dee88482d4efe"
    }
  },
  {
    "id": "intune.windows.settingscatalog.win-sc-credential-management-d-passwordless",
    "product": "intune",
    "platform": "windows",
    "category": "Settings catalog profile",
    "area": "SC - Credential Management",
    "name": "Win - OIB - SC - Credential Management - D - Passwordless",
    "description": "NOTE: Applying this policy can cause issues with UAC and elevation if not using Windows LAPS and the built-in Administrator account.",
    "scope": "device",
    "baseline_version": "3.3",
    "enforcement": "intune_profile",
    "graph_type": "deviceManagementConfigurationPolicy",
    "settings_count": 3,
    "sources": [],
    "source": {
      "path": "INTUNE/WINDOWS/IntuneManagement/SettingsCatalog/Win - OIB - SC - Credential Management - D - Passwordless - v3.3.json",
      "bytes": 30088,
      "sha256": "dd0377f28edd4a14e6325a27c89bf4d11768b92274d5b8c8612218b7104f4442"
    }
  },
  {
    "id": "intune.windows.settingscatalog.win-sc-defender-antivirus-d-additional-configuration",
    "product": "intune",
    "platform": "windows",
    "category": "Settings catalog profile",
    "area": "SC - Defender Antivirus",
    "name": "Win - OIB - SC - Defender Antivirus - D - Additional Configuration",
    "description": "NOTE: Some of these settings require the device to be onboarded to Defender for Endpoint.",
    "scope": "device",
    "baseline_version": "3.6",
    "enforcement": "intune_profile",
    "graph_type": "deviceManagementConfigurationPolicy",
    "settings_count": 10,
    "sources": [],
    "source": {
      "path": "INTUNE/WINDOWS/IntuneManagement/SettingsCatalog/Win - OIB - SC - Defender Antivirus - D - Additional Configuration - v3.6.json",
      "bytes": 60502,
      "sha256": "cf3587b12aa3d71cf0d9f7031998176d80a6da2c29e67d298974c64f9ddce49a"
    }
  },
  {
    "id": "intune.windows.settingscatalog.win-sc-device-security-d-administrator-protection",
    "product": "intune",
    "platform": "windows",
    "category": "Settings catalog profile",
    "area": "SC - Device Security",
    "name": "Win - OIB - SC - Device Security - D - Administrator Protection",
    "description": "Settings catalog profile for windows, covering sc - device security, device-scoped, 2 settings.",
    "scope": "device",
    "baseline_version": "3.7",
    "enforcement": "intune_profile",
    "graph_type": "deviceManagementConfigurationPolicy",
    "settings_count": 2,
    "sources": [],
    "source": {
      "path": "INTUNE/WINDOWS/IntuneManagement/SettingsCatalog/Win - OIB - SC - Device Security - D - Administrator Protection - v3.7.json",
      "bytes": 15272,
      "sha256": "7b933382a0270ca5fb8e4d96355ea02e664c6e34f23bffebd2625a0f324fa94a"
    }
  },
  {
    "id": "intune.windows.settingscatalog.win-sc-device-security-d-audit-and-event-logging",
    "product": "intune",
    "platform": "windows",
    "category": "Settings catalog profile",
    "area": "SC - Device Security",
    "name": "Win - OIB - SC - Device Security - D - Audit and Event Logging",
    "description": "Settings catalog profile for windows, covering sc - device security, device-scoped, 36 settings.",
    "scope": "device",
    "baseline_version": "3.7",
    "enforcement": "intune_profile",
    "graph_type": "deviceManagementConfigurationPolicy",
    "settings_count": 36,
    "sources": [],
    "source": {
      "path": "INTUNE/WINDOWS/IntuneManagement/SettingsCatalog/Win - OIB - SC - Device Security - D - Audit and Event Logging - v3.7.json",
      "bytes": 118518,
      "sha256": "1c5c55365fa25a8aea02fcaf5c352968227a1ab5b7730ac7fbabddfb246d94d1"
    }
  },
  {
    "id": "intune.windows.settingscatalog.win-sc-device-security-d-config-refresh",
    "product": "intune",
    "platform": "windows",
    "category": "Settings catalog profile",
    "area": "SC - Device Security",
    "name": "Win - OIB - SC - Device Security - D - Config Refresh",
    "description": "Settings catalog profile for windows, covering sc - device security, device-scoped, 1 setting.",
    "scope": "device",
    "baseline_version": "3.2",
    "enforcement": "intune_profile",
    "graph_type": "deviceManagementConfigurationPolicy",
    "settings_count": 1,
    "sources": [],
    "source": {
      "path": "INTUNE/WINDOWS/IntuneManagement/SettingsCatalog/Win - OIB - SC - Device Security - D - Config Refresh - v3.2.json",
      "bytes": 25224,
      "sha256": "572455cb528a4042d554af344c80b53ea886274dd0ad8dff86a97ffa532837a4"
    }
  },
  {
    "id": "intune.windows.settingscatalog.win-sc-device-security-d-enhanced-phishing-protection",
    "product": "intune",
    "platform": "windows",
    "category": "Settings catalog profile",
    "area": "SC - Device Security",
    "name": "Win - OIB - SC - Device Security - D - Enhanced Phishing Protection",
    "description": "Settings catalog profile for windows, covering sc - device security, device-scoped, 4 settings.",
    "scope": "device",
    "baseline_version": "3.0",
    "enforcement": "intune_profile",
    "graph_type": "deviceManagementConfigurationPolicy",
    "settings_count": 4,
    "sources": [],
    "source": {
      "path": "INTUNE/WINDOWS/IntuneManagement/SettingsCatalog/Win - OIB - SC - Device Security - D - Enhanced Phishing Protection - v3.0.json",
      "bytes": 31420,
      "sha256": "67e4ce44f12a611a9d260a0b2f5e0985032dd3da0905c76f78f75d42685156fb"
    }
  },
  {
    "id": "intune.windows.settingscatalog.win-sc-device-security-d-local-security-policies",
    "product": "intune",
    "platform": "windows",
    "category": "Settings catalog profile",
    "area": "SC - Device Security",
    "name": "Win - OIB - SC - Device Security - D - Local Security Policies",
    "description": "Settings catalog profile for windows, covering sc - device security, device-scoped, 23 settings.",
    "scope": "device",
    "baseline_version": "3.0",
    "enforcement": "intune_profile",
    "graph_type": "deviceManagementConfigurationPolicy",
    "settings_count": 23,
    "sources": [],
    "source": {
      "path": "INTUNE/WINDOWS/IntuneManagement/SettingsCatalog/Win - OIB - SC - Device Security - D - Local Security Policies - v3.0.json",
      "bytes": 126308,
      "sha256": "c57b2361284065a7695c23da857fdc8c20ed0dbcd49aeb15b336f3bf4cc801c9"
    }
  },
  {
    "id": "intune.windows.settingscatalog.win-sc-device-security-d-local-security-policies-24h2",
    "product": "intune",
    "platform": "windows",
    "category": "Settings catalog profile",
    "area": "SC - Device Security",
    "name": "Win - OIB - SC - Device Security - D - Local Security Policies (24H2+)",
    "description": "NOTE: For 24H2+ devices only. Disables built-in Administrator account.",
    "scope": "device",
    "baseline_version": "3.6",
    "enforcement": "intune_profile",
    "graph_type": "deviceManagementConfigurationPolicy",
    "settings_count": 23,
    "sources": [],
    "source": {
      "path": "INTUNE/WINDOWS/IntuneManagement/SettingsCatalog/Win - OIB - SC - Device Security - D - Local Security Policies (24H2+) - v3.6.json",
      "bytes": 126464,
      "sha256": "d4bdfec2432ce73a49e49b1c48dcf3eb7ead388c0e536b3fd956d2e374aedcfc"
    }
  },
  {
    "id": "intune.windows.settingscatalog.win-sc-device-security-d-location-and-privacy",
    "product": "intune",
    "platform": "windows",
    "category": "Settings catalog profile",
    "area": "SC - Device Security",
    "name": "Win - OIB - SC - Device Security - D - Location and Privacy",
    "description": "Settings catalog profile for windows, covering sc - device security, device-scoped, 3 settings.",
    "scope": "device",
    "baseline_version": "3.2",
    "enforcement": "intune_profile",
    "graph_type": "deviceManagementConfigurationPolicy",
    "settings_count": 3,
    "sources": [],
    "source": {
      "path": "INTUNE/WINDOWS/IntuneManagement/SettingsCatalog/Win - OIB - SC - Device Security - D - Location and Privacy - v3.2.json",
      "bytes": 27924,
      "sha256": "aba463f80e5c942179445a133fab48a6885279e8fb5a12ea84fdf6cdf6a5b70b"
    }
  },
  {
    "id": "intune.windows.settingscatalog.win-sc-device-security-d-login-and-lock-screen",
    "product": "intune",
    "platform": "windows",
    "category": "Settings catalog profile",
    "area": "SC - Device Security",
    "name": "Win - OIB - SC - Device Security - D - Login and Lock Screen",
    "description": "Settings catalog profile for windows, covering sc - device security, device-scoped, 10 settings.",
    "scope": "device",
    "baseline_version": "3.1",
    "enforcement": "intune_profile",
    "graph_type": "deviceManagementConfigurationPolicy",
    "settings_count": 10,
    "sources": [],
    "source": {
      "path": "INTUNE/WINDOWS/IntuneManagement/SettingsCatalog/Win - OIB - SC - Device Security - D - Login and Lock Screen - v3.1.json",
      "bytes": 64446,
      "sha256": "c26729aaef3fea227d0a1fcd3bd7ffc04137c666b3565908cfacc9980927d886"
    }
  },
  {
    "id": "intune.windows.settingscatalog.win-sc-device-security-d-printing",
    "product": "intune",
    "platform": "windows",
    "category": "Settings catalog profile",
    "area": "SC - Device Security",
    "name": "Win - OIB - SC - Device Security - D - Printing",
    "description": "Settings catalog profile for windows, covering sc - device security, device-scoped, 8 settings.",
    "scope": "device",
    "baseline_version": "3.7",
    "enforcement": "intune_profile",
    "graph_type": "deviceManagementConfigurationPolicy",
    "settings_count": 8,
    "sources": [],
    "source": {
      "path": "INTUNE/WINDOWS/IntuneManagement/SettingsCatalog/Win - OIB - SC - Device Security - D - Printing - v3.7.json",
      "bytes": 50782,
      "sha256": "c3e53730137ca35163f9e4d2e5cafa64a24606ca4c00020c5215ee7a8792fc04"
    }
  },
  {
    "id": "intune.windows.settingscatalog.win-sc-device-security-d-remote-desktop-services-and-rpc",
    "product": "intune",
    "platform": "windows",
    "category": "Settings catalog profile",
    "area": "SC - Device Security",
    "name": "Win - OIB - SC - Device Security - D - Remote Desktop Services and RPC",
    "description": "Settings catalog profile for windows, covering sc - device security, device-scoped, 9 settings.",
    "scope": "device",
    "baseline_version": "3.0",
    "enforcement": "intune_profile",
    "graph_type": "deviceManagementConfigurationPolicy",
    "settings_count": 9,
    "sources": [],
    "source": {
      "path": "INTUNE/WINDOWS/IntuneManagement/SettingsCatalog/Win - OIB - SC - Device Security - D - Remote Desktop Services and RPC - v3.0.json",
      "bytes": 68562,
      "sha256": "fe30f95d7922013723edc768fef2b6701941e00269dbc1ae400998d3f48bf26f"
    }
  },
  {
    "id": "intune.windows.settingscatalog.win-sc-device-security-d-script-file-associations",
    "product": "intune",
    "platform": "windows",
    "category": "Settings catalog profile",
    "area": "SC - Device Security",
    "name": "Win - OIB - SC - Device Security - D - Script File Associations",
    "description": "WARNING: Deploying will break running any PowerShell scripts from Intune in the User context. Amend policy if this functionality is required.",
    "scope": "device",
    "baseline_version": "3.4",
    "enforcement": "intune_profile",
    "graph_type": "deviceManagementConfigurationPolicy",
    "settings_count": 1,
    "sources": [],
    "source": {
      "path": "INTUNE/WINDOWS/IntuneManagement/SettingsCatalog/Win - OIB - SC - Device Security - D - Script File Associations - v3.4.json",
      "bytes": 21202,
      "sha256": "f759538b4d9264fbc6b4a572a8825cd251716170b7b2c5fe4f41c75cd3e55fd3"
    }
  },
  {
    "id": "intune.windows.settingscatalog.win-sc-device-security-d-security-hardening",
    "product": "intune",
    "platform": "windows",
    "category": "Settings catalog profile",
    "area": "SC - Device Security",
    "name": "Win - OIB - SC - Device Security - D - Security Hardening",
    "description": "Settings catalog profile for windows, covering sc - device security, device-scoped, 80 settings.",
    "scope": "device",
    "baseline_version": "3.7",
    "enforcement": "intune_profile",
    "graph_type": "deviceManagementConfigurationPolicy",
    "settings_count": 80,
    "sources": [],
    "source": {
      "path": "INTUNE/WINDOWS/IntuneManagement/SettingsCatalog/Win - OIB - SC - Device Security - D - Security Hardening - v3.7.json",
      "bytes": 267044,
      "sha256": "b3dc500f88c707ab2a8020c79e671d36b059e3999d3e7833678ca1c9aba30716"
    }
  },
  {
    "id": "intune.windows.settingscatalog.win-sc-device-security-d-timezone",
    "product": "intune",
    "platform": "windows",
    "category": "Settings catalog profile",
    "area": "SC - Device Security",
    "name": "Win - OIB - SC - Device Security - D - Timezone",
    "description": "Settings catalog profile for windows, covering sc - device security, device-scoped, 3 settings.",
    "scope": "device",
    "baseline_version": "3.4",
    "enforcement": "intune_profile",
    "graph_type": "deviceManagementConfigurationPolicy",
    "settings_count": 3,
    "sources": [],
    "source": {
      "path": "INTUNE/WINDOWS/IntuneManagement/SettingsCatalog/Win - OIB - SC - Device Security - D - Timezone - v3.4.json",
      "bytes": 51332,
      "sha256": "496d1e6e6c6099e3279c23e19747101ca042b88f0e5f64cb4fb435dd8da7db37"
    }
  },
  {
    "id": "intune.windows.settingscatalog.win-sc-device-security-d-user-rights",
    "product": "intune",
    "platform": "windows",
    "category": "Settings catalog profile",
    "area": "SC - Device Security",
    "name": "Win - OIB - SC - Device Security - D - User Rights",
    "description": "Settings catalog profile for windows, covering sc - device security, device-scoped, 25 settings.",
    "scope": "device",
    "baseline_version": "3.7",
    "enforcement": "intune_profile",
    "graph_type": "deviceManagementConfigurationPolicy",
    "settings_count": 25,
    "sources": [],
    "source": {
      "path": "INTUNE/WINDOWS/IntuneManagement/SettingsCatalog/Win - OIB - SC - Device Security - D - User Rights - v3.7.json",
      "bytes": 86548,
      "sha256": "ff50fcb6ff6a43feadceca269a0fcbca4ed89bbf798ac16f17452a010e8e8e3e"
    }
  },
  {
    "id": "intune.windows.settingscatalog.win-sc-device-security-d-windows-package-manager",
    "product": "intune",
    "platform": "windows",
    "category": "Settings catalog profile",
    "area": "SC - Device Security",
    "name": "Win - OIB - SC - Device Security - D - Windows Package Manager",
    "description": "Settings catalog profile for windows, covering sc - device security, device-scoped, 5 settings.",
    "scope": "device",
    "baseline_version": "3.5",
    "enforcement": "intune_profile",
    "graph_type": "deviceManagementConfigurationPolicy",
    "settings_count": 5,
    "sources": [],
    "source": {
      "path": "INTUNE/WINDOWS/IntuneManagement/SettingsCatalog/Win - OIB - SC - Device Security - D - Windows Package Manager  - v3.5.json",
      "bytes": 36368,
      "sha256": "08b34bf944c029a0d1c66b7aa8f7012f4798e91bc942aae30b15322346f2999f"
    }
  },
  {
    "id": "intune.windows.settingscatalog.win-sc-device-security-d-windows-subsystem-for-linux",
    "product": "intune",
    "platform": "windows",
    "category": "Settings catalog profile",
    "area": "SC - Device Security",
    "name": "Win - OIB - SC - Device Security - D - Windows Subsystem for Linux",
    "description": "Settings catalog profile for windows, covering sc - device security, device-scoped, 10 settings.",
    "scope": "device",
    "baseline_version": "3.2",
    "enforcement": "intune_profile",
    "graph_type": "deviceManagementConfigurationPolicy",
    "settings_count": 10,
    "sources": [],
    "source": {
      "path": "INTUNE/WINDOWS/IntuneManagement/SettingsCatalog/Win - OIB - SC - Device Security - D - Windows Subsystem for Linux - v3.2.json",
      "bytes": 60630,
      "sha256": "b061521336d330b1fcced3e40600247a1e0a4cf01d92a05fbdf7dfeba2113011"
    }
  },
  {
    "id": "intune.windows.settingscatalog.win-sc-device-security-u-device-guard-credential-guard-and-hvci",
    "product": "intune",
    "platform": "windows",
    "category": "Settings catalog profile",
    "area": "SC - Device Security",
    "name": "Win - OIB - SC - Device Security - U - Device Guard, Credential Guard and HVCI",
    "description": "WARNING: Applying this policy to Devices will cause a reboot between Device and User ESP phases! NOTE: These features are automatically enabled on a fresh Win11 22H2 or above install, however they require Windows Enterprise to function correctly. They also require hardware support: https://learn.microsoft.com/en-us/windows-hardware/design/device-experiences/oem-vbs",
    "scope": "user",
    "baseline_version": "3.7",
    "enforcement": "intune_profile",
    "graph_type": "deviceManagementConfigurationPolicy",
    "settings_count": 8,
    "sources": [],
    "source": {
      "path": "INTUNE/WINDOWS/IntuneManagement/SettingsCatalog/Win - OIB - SC - Device Security - U - Device Guard, Credential Guard and HVCI - v3.7.json",
      "bytes": 33202,
      "sha256": "44956dd36c1aa4ac0d294f8b598950f4ed47c366027d5fea3e92ad09f4923c5c"
    }
  },
  {
    "id": "intune.windows.settingscatalog.win-sc-device-security-u-power-and-device-lock",
    "product": "intune",
    "platform": "windows",
    "category": "Settings catalog profile",
    "area": "SC - Device Security",
    "name": "Win - OIB - SC - Device Security - U - Power and Device Lock",
    "description": "Settings catalog profile for windows, covering sc - device security, user-scoped, 8 settings.",
    "scope": "user",
    "baseline_version": "3.6",
    "enforcement": "intune_profile",
    "graph_type": "deviceManagementConfigurationPolicy",
    "settings_count": 8,
    "sources": [],
    "source": {
      "path": "INTUNE/WINDOWS/IntuneManagement/SettingsCatalog/Win - OIB - SC - Device Security - U - Power and Device Lock - v3.6.json",
      "bytes": 60726,
      "sha256": "b17b2675978bcf861646f5dca9e72c8b18c993ed0e7bd315f9c86c095431a343"
    }
  },
  {
    "id": "intune.windows.settingscatalog.win-sc-device-security-u-windows-sandbox",
    "product": "intune",
    "platform": "windows",
    "category": "Settings catalog profile",
    "area": "SC - Device Security",
    "name": "Win - OIB - SC - Device Security - U - Windows Sandbox",
    "description": "Settings catalog profile for windows, covering sc - device security, user-scoped, 6 settings.",
    "scope": "user",
    "baseline_version": "3.4",
    "enforcement": "intune_profile",
    "graph_type": "deviceManagementConfigurationPolicy",
    "settings_count": 6,
    "sources": [],
    "source": {
      "path": "INTUNE/WINDOWS/IntuneManagement/SettingsCatalog/Win - OIB - SC - Device Security - U - Windows Sandbox - v3.4.json",
      "bytes": 40916,
      "sha256": "883c188804970f1a293a37484cebc075c9ad3f39c7c79b3e57a8b384c7a4cd10"
    }
  },
  {
    "id": "intune.windows.settingscatalog.win-sc-device-security-u-windows-spotlight-and-org-messages",
    "product": "intune",
    "platform": "windows",
    "category": "Settings catalog profile",
    "area": "SC - Device Security",
    "name": "Win - OIB - SC - Device Security - U - Windows Spotlight and Org Messages",
    "description": "Settings catalog profile for windows, covering sc - device security, user-scoped, 5 settings.",
    "scope": "user",
    "baseline_version": "3.0",
    "enforcement": "intune_profile",
    "graph_type": "deviceManagementConfigurationPolicy",
    "settings_count": 5,
    "sources": [],
    "source": {
      "path": "INTUNE/WINDOWS/IntuneManagement/SettingsCatalog/Win - OIB - SC - Device Security - U - Windows Spotlight and Org Messages - v3.0.json",
      "bytes": 64182,
      "sha256": "201b27a1584e73718b90040388dcfb6ddefc975f73a407fd1c8309090e552e7d"
    }
  },
  {
    "id": "intune.windows.settingscatalog.win-sc-internet-explorer-legacy-d-security",
    "product": "intune",
    "platform": "windows",
    "category": "Settings catalog profile",
    "area": "SC - Internet Explorer (Legacy)",
    "name": "Win - OIB - SC - Internet Explorer (Legacy) - D - Security",
    "description": "Settings catalog profile for windows, covering sc - internet explorer (legacy), device-scoped, 118 settings.",
    "scope": "device",
    "baseline_version": "3.1.1",
    "enforcement": "intune_profile",
    "graph_type": "deviceManagementConfigurationPolicy",
    "settings_count": 118,
    "sources": [],
    "source": {
      "path": "INTUNE/WINDOWS/IntuneManagement/SettingsCatalog/Win - OIB - SC - Internet Explorer (Legacy) - D - Security - v3.1.1.json",
      "bytes": 967412,
      "sha256": "530aab6133c552fcfcd293b47616dca7c185829caf25b4a594b2839ab495fba5"
    }
  },
  {
    "id": "intune.windows.settingscatalog.win-sc-microsoft-accounts-d-configuration",
    "product": "intune",
    "platform": "windows",
    "category": "Settings catalog profile",
    "area": "SC - Microsoft Accounts",
    "name": "Win - OIB - SC - Microsoft Accounts - D - Configuration",
    "description": "Settings catalog profile for windows, covering sc - microsoft accounts, device-scoped, 5 settings.",
    "scope": "device",
    "baseline_version": "3.2",
    "enforcement": "intune_profile",
    "graph_type": "deviceManagementConfigurationPolicy",
    "settings_count": 5,
    "sources": [],
    "source": {
      "path": "INTUNE/WINDOWS/IntuneManagement/SettingsCatalog/Win - OIB - SC - Microsoft Accounts - D - Configuration - v3.2.json",
      "bytes": 36472,
      "sha256": "8182a508373b6d1654aa2f3e9a4e8cac4d4904ecd9cbc634876577d96ef46579"
    }
  },
  {
    "id": "intune.windows.settingscatalog.win-sc-microsoft-edge-d-security",
    "product": "intune",
    "platform": "windows",
    "category": "Settings catalog profile",
    "area": "SC - Microsoft Edge",
    "name": "Win - OIB - SC - Microsoft Edge - D - Security",
    "description": "Settings catalog profile for windows, covering sc - microsoft edge, device-scoped, 44 settings.",
    "scope": "device",
    "baseline_version": "3.7",
    "enforcement": "intune_profile",
    "graph_type": "deviceManagementConfigurationPolicy",
    "settings_count": 44,
    "sources": [],
    "source": {
      "path": "INTUNE/WINDOWS/IntuneManagement/SettingsCatalog/Win - OIB - SC - Microsoft Edge - D - Security - v3.7.json",
      "bytes": 154056,
      "sha256": "a6765c213fa4742283ada4fa4c0da958314ed3e00742ea46bdb21032bdafab0d"
    }
  },
  {
    "id": "intune.windows.settingscatalog.win-sc-microsoft-edge-d-updates",
    "product": "intune",
    "platform": "windows",
    "category": "Settings catalog profile",
    "area": "SC - Microsoft Edge",
    "name": "Win - OIB - SC - Microsoft Edge - D - Updates",
    "description": "Settings catalog profile for windows, covering sc - microsoft edge, device-scoped, 13 settings.",
    "scope": "device",
    "baseline_version": "3.6",
    "enforcement": "intune_profile",
    "graph_type": "deviceManagementConfigurationPolicy",
    "settings_count": 13,
    "sources": [],
    "source": {
      "path": "INTUNE/WINDOWS/IntuneManagement/SettingsCatalog/Win - OIB - SC - Microsoft Edge - D - Updates - v3.6.json",
      "bytes": 113518,
      "sha256": "2e2b37e83f7978d535b0133b11e7eb18726a2e817247aaf5e3d4fcb83ce7d3f1"
    }
  },
  {
    "id": "intune.windows.settingscatalog.win-sc-microsoft-edge-u-extensions",
    "product": "intune",
    "platform": "windows",
    "category": "Settings catalog profile",
    "area": "SC - Microsoft Edge",
    "name": "Win - OIB - SC - Microsoft Edge - U - Extensions",
    "description": "Settings catalog profile for windows, covering sc - microsoft edge, user-scoped, 4 settings.",
    "scope": "user",
    "baseline_version": "3.1",
    "enforcement": "intune_profile",
    "graph_type": "deviceManagementConfigurationPolicy",
    "settings_count": 4,
    "sources": [],
    "source": {
      "path": "INTUNE/WINDOWS/IntuneManagement/SettingsCatalog/Win - OIB - SC - Microsoft Edge - U - Extensions - v3.1.json",
      "bytes": 42134,
      "sha256": "e3be312884d6cc7c0f30431100a4cc437c3090185ebe6131e50e4f256829227a"
    }
  },
  {
    "id": "intune.windows.settingscatalog.win-sc-microsoft-edge-u-password-management",
    "product": "intune",
    "platform": "windows",
    "category": "Settings catalog profile",
    "area": "SC - Microsoft Edge",
    "name": "Win - OIB - SC - Microsoft Edge - U - Password Management",
    "description": "Settings catalog profile for windows, covering sc - microsoft edge, user-scoped, 4 settings.",
    "scope": "user",
    "baseline_version": "3.0",
    "enforcement": "intune_profile",
    "graph_type": "deviceManagementConfigurationPolicy",
    "settings_count": 4,
    "sources": [],
    "source": {
      "path": "INTUNE/WINDOWS/IntuneManagement/SettingsCatalog/Win - OIB - SC - Microsoft Edge - U - Password Management - v3.0.json",
      "bytes": 36446,
      "sha256": "d46a34c50f0952127c9804f9a59ded1fd0ccb00fc69a4476b31d2a34dfce59cb"
    }
  },
  {
    "id": "intune.windows.settingscatalog.win-sc-microsoft-edge-u-profiles-sign-in-and-sync",
    "product": "intune",
    "platform": "windows",
    "category": "Settings catalog profile",
    "area": "SC - Microsoft Edge",
    "name": "Win - OIB - SC - Microsoft Edge - U - Profiles, Sign-In and Sync",
    "description": "Settings catalog profile for windows, covering sc - microsoft edge, user-scoped, 8 settings.",
    "scope": "user",
    "baseline_version": "3.0",
    "enforcement": "intune_profile",
    "graph_type": "deviceManagementConfigurationPolicy",
    "settings_count": 8,
    "sources": [],
    "source": {
      "path": "INTUNE/WINDOWS/IntuneManagement/SettingsCatalog/Win - OIB - SC - Microsoft Edge - U - Profiles, Sign-In and Sync - v3.0.json",
      "bytes": 55524,
      "sha256": "9cba872c8d3e9266d9d3daa065366101f3ba2adb2bfc916ea0c32fc45342e9ad"
    }
  },
  {
    "id": "intune.windows.settingscatalog.win-sc-microsoft-edge-u-user-experience",
    "product": "intune",
    "platform": "windows",
    "category": "Settings catalog profile",
    "area": "SC - Microsoft Edge",
    "name": "Win - OIB - SC - Microsoft Edge - U - User Experience",
    "description": "Settings catalog profile for windows, covering sc - microsoft edge, user-scoped, 12 settings.",
    "scope": "user",
    "baseline_version": "3.7",
    "enforcement": "intune_profile",
    "graph_type": "deviceManagementConfigurationPolicy",
    "settings_count": 12,
    "sources": [],
    "source": {
      "path": "INTUNE/WINDOWS/IntuneManagement/SettingsCatalog/Win - OIB - SC - Microsoft Edge - U - User Experience - v3.7.json",
      "bytes": 47582,
      "sha256": "6d664aadcd5a37904d179feca4b21614f676ac397c21bca1fe5f067e4fdddf7f"
    }
  },
  {
    "id": "intune.windows.settingscatalog.win-sc-microsoft-office-d-security",
    "product": "intune",
    "platform": "windows",
    "category": "Settings catalog profile",
    "area": "SC - Microsoft Office",
    "name": "Win - OIB - SC - Microsoft Office - D - Security",
    "description": "NOTE: These policies are only applicable to Microsoft 365 Apps for Enterprise (included with M365 E*/A*/F*), not Microsoft 365 Apps for Business (included with M365 Business Premium).",
    "scope": "device",
    "baseline_version": "3.6",
    "enforcement": "intune_profile",
    "graph_type": "deviceManagementConfigurationPolicy",
    "settings_count": 17,
    "sources": [],
    "source": {
      "path": "INTUNE/WINDOWS/IntuneManagement/SettingsCatalog/Win - OIB - SC - Microsoft Office - D - Security - v3.6.json",
      "bytes": 932750,
      "sha256": "dda6c7572ad63e06398d8e95eb5fd48b6b5d84f320fc3c91f4a645d77a82da9c"
    }
  },
  {
    "id": "intune.windows.settingscatalog.win-sc-microsoft-office-d-updates",
    "product": "intune",
    "platform": "windows",
    "category": "Settings catalog profile",
    "area": "SC - Microsoft Office",
    "name": "Win - OIB - SC - Microsoft Office - D - Updates",
    "description": "Settings catalog profile for windows, covering sc - microsoft office, device-scoped, 4 settings.",
    "scope": "device",
    "baseline_version": "3.0",
    "enforcement": "intune_profile",
    "graph_type": "deviceManagementConfigurationPolicy",
    "settings_count": 4,
    "sources": [],
    "source": {
      "path": "INTUNE/WINDOWS/IntuneManagement/SettingsCatalog/Win - OIB - SC - Microsoft Office - D - Updates - v3.0.json",
      "bytes": 39318,
      "sha256": "fdbb0230755845b4dc9e71be6aef03697f53dc5c4ae6c45ac4c2d29cebbbb058"
    }
  },
  {
    "id": "intune.windows.settingscatalog.win-sc-microsoft-office-u-config-and-experience",
    "product": "intune",
    "platform": "windows",
    "category": "Settings catalog profile",
    "area": "SC - Microsoft Office",
    "name": "Win - OIB - SC - Microsoft Office - U - Config and Experience",
    "description": "Settings catalog profile for windows, covering sc - microsoft office, user-scoped, 25 settings.",
    "scope": "user",
    "baseline_version": "3.6",
    "enforcement": "intune_profile",
    "graph_type": "deviceManagementConfigurationPolicy",
    "settings_count": 25,
    "sources": [],
    "source": {
      "path": "INTUNE/WINDOWS/IntuneManagement/SettingsCatalog/Win - OIB - SC - Microsoft Office - U - Config and Experience - v3.6.json",
      "bytes": 154514,
      "sha256": "77fcc8af3ddf80747218d7e95b11ed47955681173d3cbe18cbe8b689e9020057"
    }
  },
  {
    "id": "intune.windows.settingscatalog.win-sc-microsoft-office-u-security",
    "product": "intune",
    "platform": "windows",
    "category": "Settings catalog profile",
    "area": "SC - Microsoft Office",
    "name": "Win - OIB - SC - Microsoft Office - U - Security",
    "description": "NOTE: These policies are only applicable to Microsoft 365 Apps for Enterprise (included with M365 E*/A*/F*), not Microsoft 365 Apps for Business (included with M365 Business Premium).",
    "scope": "user",
    "baseline_version": "3.6",
    "enforcement": "intune_profile",
    "graph_type": "deviceManagementConfigurationPolicy",
    "settings_count": 108,
    "sources": [],
    "source": {
      "path": "INTUNE/WINDOWS/IntuneManagement/SettingsCatalog/Win - OIB - SC - Microsoft Office - U - Security - v3.6.json",
      "bytes": 1079660,
      "sha256": "f8fc699ae56571efb64ffa5b3069430dae137abf4f9b8412b5fa5a145038a0d1"
    }
  },
  {
    "id": "intune.windows.settingscatalog.win-sc-microsoft-onedrive-d-configuration",
    "product": "intune",
    "platform": "windows",
    "category": "Settings catalog profile",
    "area": "SC - Microsoft OneDrive",
    "name": "Win - OIB - SC - Microsoft OneDrive - D - Configuration",
    "description": "Settings catalog profile for windows, covering sc - microsoft onedrive, device-scoped, 10 settings.",
    "scope": "device",
    "baseline_version": "3.2",
    "enforcement": "intune_profile",
    "graph_type": "deviceManagementConfigurationPolicy",
    "settings_count": 10,
    "sources": [],
    "source": {
      "path": "INTUNE/WINDOWS/IntuneManagement/SettingsCatalog/Win - OIB - SC - Microsoft OneDrive - D - Configuration - v3.2.json",
      "bytes": 120320,
      "sha256": "e5edb50e0547a2ce676481dd5c48c07aba5174dcfd8d0d435baf617ae243d39f"
    }
  },
  {
    "id": "intune.windows.settingscatalog.win-sc-microsoft-onedrive-u-configuration",
    "product": "intune",
    "platform": "windows",
    "category": "Settings catalog profile",
    "area": "SC - Microsoft OneDrive",
    "name": "Win - OIB - SC - Microsoft OneDrive - U - Configuration",
    "description": "Settings catalog profile for windows, covering sc - microsoft onedrive, user-scoped, 4 settings.",
    "scope": "user",
    "baseline_version": "3.0",
    "enforcement": "intune_profile",
    "graph_type": "deviceManagementConfigurationPolicy",
    "settings_count": 4,
    "sources": [],
    "source": {
      "path": "INTUNE/WINDOWS/IntuneManagement/SettingsCatalog/Win - OIB - SC - Microsoft OneDrive - U - Configuration - v3.0.json",
      "bytes": 45054,
      "sha256": "f53471bc5e484bc0b4450b7e60ea0a52d39e739ff819ffa56f83fba4088c9789"
    }
  },
  {
    "id": "intune.windows.settingscatalog.win-sc-microsoft-store-d-configuration",
    "product": "intune",
    "platform": "windows",
    "category": "Settings catalog profile",
    "area": "SC - Microsoft Store",
    "name": "Win - OIB - SC - Microsoft Store - D - Configuration",
    "description": "Settings catalog profile for windows, covering sc - microsoft store, device-scoped, 7 settings.",
    "scope": "device",
    "baseline_version": "3.4",
    "enforcement": "intune_profile",
    "graph_type": "deviceManagementConfigurationPolicy",
    "settings_count": 7,
    "sources": [],
    "source": {
      "path": "INTUNE/WINDOWS/IntuneManagement/SettingsCatalog/Win - OIB - SC - Microsoft Store - D - Configuration - v3.4.json",
      "bytes": 46062,
      "sha256": "9343811399770c521df5dc7aebd3b795d377cec8744105cf38b49bef628e6350"
    }
  },
  {
    "id": "intune.windows.settingscatalog.win-sc-microsoft-store-u-configuration",
    "product": "intune",
    "platform": "windows",
    "category": "Settings catalog profile",
    "area": "SC - Microsoft Store",
    "name": "Win - OIB - SC - Microsoft Store - U - Configuration",
    "description": "NOTE: The \"Turn off the Store application\" setting does not work on Windows Pro/Business SKU's: https://learn.microsoft.com/en-gb/windows/client-management/mdm/policy-csp-admx-windowsstore?WT.mc_id=Portal-fx#removewindowsstore_2",
    "scope": "user",
    "baseline_version": "3.3",
    "enforcement": "intune_profile",
    "graph_type": "deviceManagementConfigurationPolicy",
    "settings_count": 3,
    "sources": [],
    "source": {
      "path": "INTUNE/WINDOWS/IntuneManagement/SettingsCatalog/Win - OIB - SC - Microsoft Store - U - Configuration - v3.3.json",
      "bytes": 27214,
      "sha256": "2bb91028fb85615b04d3bfe6b59d69461eff18050babe31ee363872860f6dd1c"
    }
  },
  {
    "id": "intune.windows.settingscatalog.win-sc-windows-apps-d-in-box-app-removal",
    "product": "intune",
    "platform": "windows",
    "category": "Settings catalog profile",
    "area": "SC - Windows Apps",
    "name": "Win - OIB - SC - Windows Apps - D - In-Box App Removal",
    "description": "NOTE: This policy will only apply to devices running Windows Enterprise",
    "scope": "device",
    "baseline_version": "3.7",
    "enforcement": "intune_profile",
    "graph_type": "deviceManagementConfigurationPolicy",
    "settings_count": 1,
    "sources": [],
    "source": {
      "path": "INTUNE/WINDOWS/IntuneManagement/SettingsCatalog/Win - OIB - SC - Windows Apps - D - In-Box App Removal - v3.7.json",
      "bytes": 53240,
      "sha256": "ddd6ac6b9aad18811888492aa232adeaf24071db852a449d48d9fa4f91161e5e"
    }
  },
  {
    "id": "intune.windows.settingscatalog.win-sc-windows-hello-for-business-d-cloud-kerberos-trust",
    "product": "intune",
    "platform": "windows",
    "category": "Settings catalog profile",
    "area": "SC - Windows Hello for Business",
    "name": "Win - OIB - SC - Windows Hello for Business - D - Cloud Kerberos Trust",
    "description": "NOTE: Requires setup of Cloud Kerberos Trust to function. https://learn.microsoft.com/en-us/windows/security/identity-protection/hello-for-business/deploy/hybrid-cloud-kerberos-trust",
    "scope": "device",
    "baseline_version": "3.5",
    "enforcement": "intune_profile",
    "graph_type": "deviceManagementConfigurationPolicy",
    "settings_count": 2,
    "sources": [],
    "source": {
      "path": "INTUNE/WINDOWS/IntuneManagement/SettingsCatalog/Win - OIB - SC - Windows Hello for Business - D - Cloud Kerberos Trust - v3.5.json",
      "bytes": 27280,
      "sha256": "76303796257e2a30bbc98260b52808e59faeaf2bb4024f144715d19bb1ef2a44"
    }
  },
  {
    "id": "intune.windows.settingscatalog.win-sc-windows-update-for-business-d-delivery-optimisation",
    "product": "intune",
    "platform": "windows",
    "category": "Settings catalog profile",
    "area": "SC - Windows Update for Business",
    "name": "Win - OIB - SC - Windows Update for Business - D - Delivery Optimisation",
    "description": "Settings catalog profile for windows, covering sc - windows update for business, device-scoped, 12 settings.",
    "scope": "device",
    "baseline_version": "3.0",
    "enforcement": "intune_profile",
    "graph_type": "deviceManagementConfigurationPolicy",
    "settings_count": 12,
    "sources": [],
    "source": {
      "path": "INTUNE/WINDOWS/IntuneManagement/SettingsCatalog/Win - OIB - SC - Windows Update for Business - D - Delivery Optimisation - v3.0.json",
      "bytes": 63104,
      "sha256": "c2d801cb2e457050c4f66424c929c2e20a6b13950e20e376157c62f48595ec6d"
    }
  },
  {
    "id": "intune.windows.settingscatalog.win-sc-windows-update-for-business-d-reports-and-telemetry",
    "product": "intune",
    "platform": "windows",
    "category": "Settings catalog profile",
    "area": "SC - Windows Update for Business",
    "name": "Win - OIB - SC - Windows Update for Business - D - Reports and Telemetry",
    "description": "NOTE: Contains policies required for Windows Update for Business Reports. Further configuration required: https://learn.microsoft.com/en-us/windows/deployment/update/wufb-reports-enable",
    "scope": "device",
    "baseline_version": "3.0",
    "enforcement": "intune_profile",
    "graph_type": "deviceManagementConfigurationPolicy",
    "settings_count": 5,
    "sources": [],
    "source": {
      "path": "INTUNE/WINDOWS/IntuneManagement/SettingsCatalog/Win - OIB - SC - Windows Update for Business - D - Reports and Telemetry - v3.0.json",
      "bytes": 36686,
      "sha256": "e6532b9d2d9e155651b8986ed138fb583020b84dffbb3c4aa517df6dd0009d89"
    }
  },
  {
    "id": "intune.windows.settingscatalog.win-sc-windows-user-experience-d-feature-configuration",
    "product": "intune",
    "platform": "windows",
    "category": "Settings catalog profile",
    "area": "SC - Windows User Experience",
    "name": "Win - OIB - SC - Windows User Experience - D - Feature Configuration",
    "description": "Settings catalog profile for windows, covering sc - windows user experience, device-scoped, 6 settings.",
    "scope": "device",
    "baseline_version": "3.1",
    "enforcement": "intune_profile",
    "graph_type": "deviceManagementConfigurationPolicy",
    "settings_count": 6,
    "sources": [],
    "source": {
      "path": "INTUNE/WINDOWS/IntuneManagement/SettingsCatalog/Win - OIB - SC - Windows User Experience - D - Feature Configuration - v3.1.json",
      "bytes": 40944,
      "sha256": "a39a8e83efc0beb19ef14d54793a69688c51bc35fc1aec08507c135f58bc752f"
    }
  },
  {
    "id": "intune.windows.settingscatalog.win-sc-windows-user-experience-d-settings-sync",
    "product": "intune",
    "platform": "windows",
    "category": "Settings catalog profile",
    "area": "SC - Windows User Experience",
    "name": "Win - OIB - SC - Windows User Experience - D - Settings Sync",
    "description": "NOTE: This policy assumes you have Enabled the Windows Backup and Restore feature in the Devices > Windows > Enrollment page: https://techcommunity.microsoft.com/blog/windows-itpro-blog/windows-backup-for-organizations-is-now-available/4441655",
    "scope": "device",
    "baseline_version": "3.7",
    "enforcement": "intune_profile",
    "graph_type": "deviceManagementConfigurationPolicy",
    "settings_count": 3,
    "sources": [],
    "source": {
      "path": "INTUNE/WINDOWS/IntuneManagement/SettingsCatalog/Win - OIB - SC - Windows User Experience - D - Settings Sync - v3.7.json",
      "bytes": 19880,
      "sha256": "a59f07e5d5724328c0f26714207310b42621a3aaac80f4992036d7db16ee1777"
    }
  },
  {
    "id": "intune.windows.settingscatalog.win-sc-windows-user-experience-u-copilot",
    "product": "intune",
    "platform": "windows",
    "category": "Settings catalog profile",
    "area": "SC - Windows User Experience",
    "name": "Win - OIB - SC - Windows User Experience - U - Copilot",
    "description": "Settings catalog profile for windows, covering sc - windows user experience, user-scoped, 1 setting.",
    "scope": "user",
    "baseline_version": "3.6",
    "enforcement": "intune_profile",
    "graph_type": "deviceManagementConfigurationPolicy",
    "settings_count": 1,
    "sources": [],
    "source": {
      "path": "INTUNE/WINDOWS/IntuneManagement/SettingsCatalog/Win - OIB - SC - Windows User Experience - U - Copilot - v3.6.json",
      "bytes": 17166,
      "sha256": "644412010e68ff3c667751da30a63c28d3293574c4534a1fb104f098da71cd14"
    }
  },
  {
    "id": "intune.windows.updatepolicies.win-wufb-ring-1-pilot",
    "product": "intune",
    "platform": "windows",
    "category": "Update ring",
    "area": null,
    "name": "Win - OIB - WUfB - Ring 1 - Pilot",
    "description": "Devices in this ring recieve updates immediately after release with 1 day grace period before a forced reboot.",
    "scope": null,
    "baseline_version": "3.0",
    "enforcement": "intune_profile",
    "graph_type": "windowsUpdateForBusinessConfiguration",
    "settings_count": null,
    "sources": [],
    "source": {
      "path": "INTUNE/WINDOWS/IntuneManagement/UpdatePolicies/Win - OIB - WUfB - Ring 1 - Pilot - v3.0.json",
      "bytes": 21186,
      "sha256": "a70bb30ed56e44624638a378d7f12ff07fbf57e2e2d10f41ad99bc041564a140"
    }
  },
  {
    "id": "intune.windows.updatepolicies.win-wufb-ring-2-uat",
    "product": "intune",
    "platform": "windows",
    "category": "Update ring",
    "area": null,
    "name": "Win - OIB - WUfB - Ring 2 - UAT",
    "description": "Devices in this ring receive updates 3 days after release and have a 0-day deadline on install with 2 day grace period before a forced reboot.",
    "scope": null,
    "baseline_version": "3.0",
    "enforcement": "intune_profile",
    "graph_type": "windowsUpdateForBusinessConfiguration",
    "settings_count": null,
    "sources": [],
    "source": {
      "path": "INTUNE/WINDOWS/IntuneManagement/UpdatePolicies/Win - OIB - WUfB - Ring 2 - UAT - v3.0.json",
      "bytes": 21246,
      "sha256": "44e8465a05cd2019cc3146dda9dd95d2e49777aef70a194e91a66cd7e6efc289"
    }
  },
  {
    "id": "intune.windows.updatepolicies.win-wufb-ring-3-production",
    "product": "intune",
    "platform": "windows",
    "category": "Update ring",
    "area": null,
    "name": "Win - OIB - WUfB - Ring 3 - Production",
    "description": "Devices in this ring receive updates 10 days after release and have a 2-day deadline on install with 1 day grace period before a forced reboot.",
    "scope": null,
    "baseline_version": "3.0",
    "enforcement": "intune_profile",
    "graph_type": "windowsUpdateForBusinessConfiguration",
    "settings_count": null,
    "sources": [],
    "source": {
      "path": "INTUNE/WINDOWS/IntuneManagement/UpdatePolicies/Win - OIB - WUfB - Ring 3 - Production - v3.0.json",
      "bytes": 21264,
      "sha256": "e8993a99b307e3a0d5f4217dcb806f1aa09d0b57faf036cc448563c1ca56aeab"
    }
  },
  {
    "id": "intune.windows365.compliancepolicies.win365-compliance-u-device-health",
    "product": "intune",
    "platform": "windows365",
    "category": "Compliance policy",
    "area": "Compliance",
    "name": "Win365 - OIB - Compliance - U - Device Health",
    "description": "Compliance policy for windows365, covering compliance, user-scoped.",
    "scope": "user",
    "baseline_version": "1.0",
    "enforcement": "intune_compliance_policy",
    "graph_type": "windows10CompliancePolicy",
    "settings_count": null,
    "sources": [],
    "source": {
      "path": "INTUNE/WINDOWS365/IntuneManagement/CompliancePolicies/Win365 - OIB - Compliance - U - Device Health - v1.0.json",
      "bytes": 23366,
      "sha256": "c7f8fb84b3b870526157b69d69ae88e3fc9cdce21a50c45014b9b8bc14f7bfaf"
    }
  },
  {
    "id": "intune.windows365.nativeimport.win365-device-security-d-connectivity-settings",
    "product": "intune",
    "platform": "windows365",
    "category": "Native import profile",
    "area": "Device Security",
    "name": "Win365 - OIB - Device Security - D - Connectivity Settings",
    "description": "Native import profile for windows365, covering device security, device-scoped, 5 settings.",
    "scope": "device",
    "baseline_version": "1.0",
    "enforcement": "intune_profile",
    "graph_type": null,
    "settings_count": 5,
    "sources": [],
    "source": {
      "path": "INTUNE/WINDOWS365/NativeImport/Win365 - OIB - Device Security - D - Connectivity Settings - v1.0.json",
      "bytes": 4918,
      "sha256": "dd1f7fc20e37a5bcb9801f6a0f137ac0ef379422d526fa2319cc0e543fb77ccd"
    }
  },
  {
    "id": "intune.windows365.nativeimport.win365-device-security-d-resource-redirection",
    "product": "intune",
    "platform": "windows365",
    "category": "Native import profile",
    "area": "Device Security",
    "name": "Win365 - OIB - Device Security - D - Resource Redirection",
    "description": "Native import profile for windows365, covering device security, device-scoped, 8 settings.",
    "scope": "device",
    "baseline_version": "1.0",
    "enforcement": "intune_profile",
    "graph_type": null,
    "settings_count": 8,
    "sources": [],
    "source": {
      "path": "INTUNE/WINDOWS365/NativeImport/Win365 - OIB - Device Security - D - Resource Redirection - v1.0.json",
      "bytes": 5891,
      "sha256": "0cc230f2e4c40a8cae85a5e43bb36aaea1ce7e66bbb5af20d4766dd7736f0ae3"
    }
  },
  {
    "id": "intune.windows365.settingscatalog.win365-device-security-d-connectivity-settings",
    "product": "intune",
    "platform": "windows365",
    "category": "Settings catalog profile",
    "area": "Device Security",
    "name": "Win365 - OIB - Device Security - D - Connectivity Settings",
    "description": "Settings catalog profile for windows365, covering device security, device-scoped, 5 settings.",
    "scope": "device",
    "baseline_version": "1.0",
    "enforcement": "intune_profile",
    "graph_type": "deviceManagementConfigurationPolicy",
    "settings_count": 5,
    "sources": [],
    "source": {
      "path": "INTUNE/WINDOWS365/IntuneManagement/SettingsCatalog/Win365 - OIB - Device Security - D - Connectivity Settings - v1.0.json",
      "bytes": 45038,
      "sha256": "97edd0a963706ddf2e304b0c267115b83a6a6ac447cdfb0359292bf7516e72d7"
    }
  },
  {
    "id": "intune.windows365.settingscatalog.win365-device-security-d-resource-redirection",
    "product": "intune",
    "platform": "windows365",
    "category": "Settings catalog profile",
    "area": "Device Security",
    "name": "Win365 - OIB - Device Security - D - Resource Redirection",
    "description": "Settings catalog profile for windows365, covering device security, device-scoped, 8 settings.",
    "scope": "device",
    "baseline_version": "1.0",
    "enforcement": "intune_profile",
    "graph_type": "deviceManagementConfigurationPolicy",
    "settings_count": 8,
    "sources": [],
    "source": {
      "path": "INTUNE/WINDOWS365/IntuneManagement/SettingsCatalog/Win365 - OIB - Device Security - D - Resource Redirection - v1.0.json",
      "bytes": 55098,
      "sha256": "987f51abb7463e92244cc77cccc36364f61fb63952bd67008947f146d3fb5ff7"
    }
  },
  {
    "id": "mdca.activitypolicies.activity-by-on-leave-terminated-adjacent-employee",
    "product": "mdca",
    "platform": null,
    "category": "Activity policy",
    "area": "Threat detection",
    "name": "MDCA Baseline - Activity by on-leave / terminated-adjacent employee",
    "description": "Alerts when a member of an Entra ID group representing employees on unpaid leave (or another similarly sensitive offboarding-adjacent population) is active on any connected cloud resource.",
    "scope": null,
    "baseline_version": null,
    "enforcement": "mdca_policy_document",
    "vendor_severity": "Medium",
    "deployment_status": "Not created by default - recommended baseline policy to create",
    "confidence": "high",
    "sources": [
      "https://learn.microsoft.com/en-us/defender-cloud-apps/policies-threat-protection"
    ],
    "source": {
      "path": "DEFENDER_CLOUD_APPS/ActivityPolicies/activity-policies.yaml",
      "bytes": 6652,
      "sha256": "936a0d396f4a22071d544574d8c2433423dbf9c567607dfdd9e89eb4d0c22d47"
    }
  },
  {
    "id": "mdca.activitypolicies.admin-activity-from-a-risky-ip-address",
    "product": "mdca",
    "platform": null,
    "category": "Activity policy",
    "area": "Threat detection",
    "name": "MDCA Baseline - Admin activity from a risky IP address",
    "description": "Alerts when an administrative activity is performed from an IP address tagged Risky by Defender for Cloud Apps threat intelligence, so it can be triaged as a possible privileged-account compromise.",
    "scope": null,
    "baseline_version": null,
    "enforcement": "mdca_policy_document",
    "vendor_severity": "High",
    "deployment_status": "Not created by default - recommended baseline policy to create",
    "confidence": "high",
    "sources": [
      "https://learn.microsoft.com/en-us/defender-cloud-apps/policies-threat-protection"
    ],
    "source": {
      "path": "DEFENDER_CLOUD_APPS/ActivityPolicies/activity-policies.yaml",
      "bytes": 6652,
      "sha256": "936a0d396f4a22071d544574d8c2433423dbf9c567607dfdd9e89eb4d0c22d47"
    }
  },
  {
    "id": "mdca.activitypolicies.mass-download-possible-data-exfiltration",
    "product": "mdca",
    "platform": null,
    "category": "Activity policy",
    "area": "Threat detection",
    "name": "MDCA Baseline - Mass download (possible data exfiltration)",
    "description": "Alerts when a user downloads an unusually large number of files in a short window, Microsoft's documented pattern for detecting data exfiltration via mass download.",
    "scope": null,
    "baseline_version": null,
    "enforcement": "mdca_policy_document",
    "vendor_severity": "High",
    "deployment_status": "Not created by default - recommended baseline policy to create",
    "confidence": "flagged",
    "sources": [
      "https://learn.microsoft.com/en-us/defender-cloud-apps/policies-threat-protection"
    ],
    "source": {
      "path": "DEFENDER_CLOUD_APPS/ActivityPolicies/activity-policies.yaml",
      "bytes": 6652,
      "sha256": "936a0d396f4a22071d544574d8c2433423dbf9c567607dfdd9e89eb4d0c22d47"
    }
  },
  {
    "id": "mdca.activitypolicies.outdated-browser-or-os-in-use",
    "product": "mdca",
    "platform": null,
    "category": "Activity policy",
    "area": "Threat detection",
    "name": "MDCA Baseline - Outdated browser or OS in use",
    "description": "Notifies users accessing sanctioned apps with a browser or OS version tagged outdated, as a lightweight compliance/security-hygiene nudge.",
    "scope": null,
    "baseline_version": null,
    "enforcement": "mdca_policy_document",
    "vendor_severity": "Low",
    "deployment_status": "Not created by default - recommended baseline policy to create",
    "confidence": "high",
    "sources": [
      "https://learn.microsoft.com/en-us/defender-cloud-apps/policies-threat-protection"
    ],
    "source": {
      "path": "DEFENDER_CLOUD_APPS/ActivityPolicies/activity-policies.yaml",
      "bytes": 6652,
      "sha256": "936a0d396f4a22071d544574d8c2433423dbf9c567607dfdd9e89eb4d0c22d47"
    }
  },
  {
    "id": "mdca.activitypolicies.rogue-admin-takeover-repeated-password-resets",
    "product": "mdca",
    "platform": null,
    "category": "Activity policy",
    "area": "Threat detection",
    "name": "MDCA Baseline - Rogue admin takeover (repeated password resets)",
    "description": "Alerts on repeated password-change/reset activity performed by members of an admin group, which can indicate an attacker who has taken over an admin account and is resetting other accounts' credentials for lateral movement.",
    "scope": null,
    "baseline_version": null,
    "enforcement": "mdca_policy_document",
    "vendor_severity": "High",
    "deployment_status": "Not created by default - recommended baseline policy to create",
    "confidence": "flagged",
    "sources": [
      "https://learn.microsoft.com/en-us/defender-cloud-apps/policies-threat-protection"
    ],
    "source": {
      "path": "DEFENDER_CLOUD_APPS/ActivityPolicies/activity-policies.yaml",
      "bytes": 6652,
      "sha256": "936a0d396f4a22071d544574d8c2433423dbf9c567607dfdd9e89eb4d0c22d47"
    }
  },
  {
    "id": "mdca.activitypolicies.service-account-activity-from-external-ip",
    "product": "mdca",
    "platform": null,
    "category": "Activity policy",
    "area": "Threat detection",
    "name": "MDCA Baseline - Service account activity from external IP",
    "description": "Alerts when an identity matching your service-account naming convention (e.g. an \"svc\" prefix) is active from an IP address not tagged Internal or Corporate, indicating possible credential misuse or a compromised automation account originating outside expected network boundaries.",
    "scope": null,
    "baseline_version": null,
    "enforcement": "mdca_policy_document",
    "vendor_severity": "Medium",
    "deployment_status": "Not created by default - recommended baseline policy to create",
    "confidence": "high",
    "sources": [
      "https://learn.microsoft.com/en-us/defender-cloud-apps/policies-threat-protection"
    ],
    "source": {
      "path": "DEFENDER_CLOUD_APPS/ActivityPolicies/activity-policies.yaml",
      "bytes": 6652,
      "sha256": "936a0d396f4a22071d544574d8c2433423dbf9c567607dfdd9e89eb4d0c22d47"
    }
  },
  {
    "id": "mdca.anomalydetectionpolicies.activity-from-infrequent-country-region",
    "product": "mdca",
    "platform": null,
    "category": "Anomaly detection policy",
    "area": "Threat detection",
    "name": "MDCA Baseline - Activity from infrequent country/region",
    "description": "Flags activity from a location that is new or rarely used, either for the specific user or across the org, using a 7-day learning period before alerting begins.",
    "scope": null,
    "baseline_version": null,
    "enforcement": "mdca_built_in_policy",
    "vendor_severity": "Medium",
    "deployment_status": "Enabled by default",
    "confidence": "high",
    "sources": [
      "https://learn.microsoft.com/en-us/defender-cloud-apps/anomaly-detection-policy",
      "https://learn.microsoft.com/en-us/defender-cloud-apps/policies-threat-protection"
    ],
    "source": {
      "path": "DEFENDER_CLOUD_APPS/AnomalyDetectionPolicies/anomaly-detection-policies.yaml",
      "bytes": 10538,
      "sha256": "1a08d6c52aa617f989e3c987c4d9ad96e4a60e5c71d62b2241b1977ce6575b34"
    }
  },
  {
    "id": "mdca.anomalydetectionpolicies.activity-performed-by-terminated-user",
    "product": "mdca",
    "platform": null,
    "category": "Anomaly detection policy",
    "area": "Threat detection",
    "name": "MDCA Baseline - Activity performed by terminated user",
    "description": "Flags activity in a connected SaaS app performed by an identity whose Microsoft Entra ID account was deleted, but who retains access in another platform (e.g. AWS, Salesforce) not tied to the primary SSO account -- a common insider-risk gap when offboarding doesn't fully de-provision every system.",
    "scope": null,
    "baseline_version": null,
    "enforcement": "mdca_built_in_policy",
    "vendor_severity": "High",
    "deployment_status": "Enabled by default",
    "confidence": "high",
    "sources": [
      "https://learn.microsoft.com/en-us/defender-cloud-apps/anomaly-detection-policy"
    ],
    "source": {
      "path": "DEFENDER_CLOUD_APPS/AnomalyDetectionPolicies/anomaly-detection-policies.yaml",
      "bytes": 10538,
      "sha256": "1a08d6c52aa617f989e3c987c4d9ad96e4a60e5c71d62b2241b1977ce6575b34"
    }
  },
  {
    "id": "mdca.anomalydetectionpolicies.impossible-travel",
    "product": "mdca",
    "platform": null,
    "category": "Anomaly detection policy",
    "area": "Threat detection",
    "name": "MDCA Baseline - Impossible travel",
    "description": "Flags two activities from the same identity originating from geographically distant locations in less time than travel between them would take. Uses a 7-day learning period per new user and machine-learning suppression to reduce false positives from VPNs and cloud-provider egress IPs. Locations are compared at country/region granularity, so same-country or bordering-country pairs never alert.",
    "scope": null,
    "baseline_version": null,
    "enforcement": "mdca_built_in_policy",
    "vendor_severity": "High",
    "deployment_status": "Enabled by default",
    "confidence": "medium",
    "sources": [
      "https://learn.microsoft.com/en-us/defender-cloud-apps/anomaly-detection-policy",
      "https://learn.microsoft.com/en-us/defender-cloud-apps/best-practices"
    ],
    "source": {
      "path": "DEFENDER_CLOUD_APPS/AnomalyDetectionPolicies/anomaly-detection-policies.yaml",
      "bytes": 10538,
      "sha256": "1a08d6c52aa617f989e3c987c4d9ad96e4a60e5c71d62b2241b1977ce6575b34"
    }
  },
  {
    "id": "mdca.anomalydetectionpolicies.leaked-credentials",
    "product": "mdca",
    "platform": null,
    "category": "Anomaly detection policy",
    "area": "Threat detection",
    "name": "MDCA Baseline - Leaked credentials",
    "description": "Matches credentials seen posted on the dark web / paste sites / traded on the black market (via Microsoft threat intelligence) against credentials used inside the tenant.",
    "scope": null,
    "baseline_version": null,
    "enforcement": "mdca_built_in_policy",
    "vendor_severity": "High",
    "deployment_status": "Enabled by default",
    "confidence": "high",
    "sources": [
      "https://learn.microsoft.com/en-us/defender-cloud-apps/policies-threat-protection"
    ],
    "source": {
      "path": "DEFENDER_CLOUD_APPS/AnomalyDetectionPolicies/anomaly-detection-policies.yaml",
      "bytes": 10538,
      "sha256": "1a08d6c52aa617f989e3c987c4d9ad96e4a60e5c71d62b2241b1977ce6575b34"
    }
  },
  {
    "id": "mdca.anomalydetectionpolicies.malware-detection",
    "product": "mdca",
    "platform": null,
    "category": "Anomaly detection policy",
    "area": "Threat detection",
    "name": "MDCA Baseline - Malware detection",
    "description": "Identifies malicious files in connected cloud storage using Microsoft threat intelligence, and supports File Sandboxing (Box, Dropbox, Google Workspace) for deeper heuristic-based scanning. Notably this policy ships OFF, unlike most other anomaly detections -- it must be explicitly enabled to get malware coverage for cloud-stored files. Pair with the \"Block malware on upload or download\" session policy for real-time blocking rather than after-the-fact detection.",
    "scope": null,
    "baseline_version": null,
    "enforcement": "mdca_built_in_policy",
    "vendor_severity": "High",
    "deployment_status": "DISABLED by default -- recommended to enable as part of this baseline",
    "confidence": "high",
    "sources": [
      "https://learn.microsoft.com/en-us/defender-cloud-apps/anomaly-detection-policy",
      "https://learn.microsoft.com/en-us/defender-cloud-apps/policies-threat-protection"
    ],
    "source": {
      "path": "DEFENDER_CLOUD_APPS/AnomalyDetectionPolicies/anomaly-detection-policies.yaml",
      "bytes": 10538,
      "sha256": "1a08d6c52aa617f989e3c987c4d9ad96e4a60e5c71d62b2241b1977ce6575b34"
    }
  },
  {
    "id": "mdca.anomalydetectionpolicies.multiple-failed-login-attempts",
    "product": "mdca",
    "platform": null,
    "category": "Anomaly detection policy",
    "area": "Threat detection",
    "name": "MDCA Baseline - Multiple failed login attempts",
    "description": "Flags a user with multiple failed login attempts in a single session relative to their learned baseline, indicative of a possible breach/brute-force attempt.",
    "scope": null,
    "baseline_version": null,
    "enforcement": "mdca_built_in_policy",
    "vendor_severity": "Medium",
    "deployment_status": "Enabled by default",
    "confidence": "high",
    "sources": [
      "https://learn.microsoft.com/en-us/defender-cloud-apps/anomaly-detection-policy"
    ],
    "source": {
      "path": "DEFENDER_CLOUD_APPS/AnomalyDetectionPolicies/anomaly-detection-policies.yaml",
      "bytes": 10538,
      "sha256": "1a08d6c52aa617f989e3c987c4d9ad96e4a60e5c71d62b2241b1977ce6575b34"
    }
  },
  {
    "id": "mdca.anomalydetectionpolicies.multiple-virtual-machine-deletion-activities",
    "product": "mdca",
    "platform": null,
    "category": "Anomaly detection policy",
    "area": "Threat detection",
    "name": "MDCA Baseline - Multiple virtual machine deletion activities",
    "description": "Flags a user deleting multiple VMs in a single session relative to the org's baseline, in connected IaaS platforms (Azure, AWS, GCP).",
    "scope": null,
    "baseline_version": null,
    "enforcement": "mdca_built_in_policy",
    "vendor_severity": "Medium",
    "deployment_status": "Enabled by default",
    "confidence": "high",
    "sources": [
      "https://learn.microsoft.com/en-us/defender-cloud-apps/anomaly-detection-policy"
    ],
    "source": {
      "path": "DEFENDER_CLOUD_APPS/AnomalyDetectionPolicies/anomaly-detection-policies.yaml",
      "bytes": 10538,
      "sha256": "1a08d6c52aa617f989e3c987c4d9ad96e4a60e5c71d62b2241b1977ce6575b34"
    }
  },
  {
    "id": "mdca.anomalydetectionpolicies.ransomware-payment-instruction-file-uploaded-to-application",
    "product": "mdca",
    "platform": null,
    "category": "Anomaly detection policy",
    "area": "Threat detection",
    "name": "MDCA Baseline - Ransomware payment instruction file uploaded to {Application}",
    "description": "Detects patterns indicative of ransomware activity in Microsoft 365, Google Workspace, Box, and Dropbox (e.g. high-rate file uploads/deletions consistent with an encryption sweep, or known ransom-note filenames/extensions), combining connected-API logs with threat intelligence.",
    "scope": null,
    "baseline_version": null,
    "enforcement": "mdca_built_in_policy",
    "vendor_severity": "High",
    "deployment_status": "Enabled by default under the dynamic threat detection model (June 2025+); formerly named 'Ransomware activity'",
    "confidence": "high",
    "sources": [
      "https://learn.microsoft.com/en-us/defender-cloud-apps/anomaly-detection-policy",
      "https://learn.microsoft.com/en-us/defender-cloud-apps/best-practices"
    ],
    "source": {
      "path": "DEFENDER_CLOUD_APPS/AnomalyDetectionPolicies/anomaly-detection-policies.yaml",
      "bytes": 10538,
      "sha256": "1a08d6c52aa617f989e3c987c4d9ad96e4a60e5c71d62b2241b1977ce6575b34"
    }
  },
  {
    "id": "mdca.anomalydetectionpolicies.suspicious-inbox-manipulation-rules",
    "product": "mdca",
    "platform": null,
    "category": "Anomaly detection policy",
    "area": "Threat detection",
    "name": "MDCA Baseline - Suspicious inbox manipulation rules",
    "description": "Flags suspicious inbox rules that delete/move messages or folders -- often a sign of a compromised mailbox being used to hide activity or distribute spam/malware. Requires Exchange for email.",
    "scope": null,
    "baseline_version": null,
    "enforcement": "mdca_built_in_policy",
    "vendor_severity": "Medium",
    "deployment_status": "Enabled by default under the dynamic threat detection model (June 2025+); legacy name was the same",
    "confidence": "high",
    "sources": [
      "https://learn.microsoft.com/en-us/defender-cloud-apps/anomaly-detection-policy",
      "https://learn.microsoft.com/en-us/defender-cloud-apps/policies-threat-protection"
    ],
    "source": {
      "path": "DEFENDER_CLOUD_APPS/AnomalyDetectionPolicies/anomaly-detection-policies.yaml",
      "bytes": 10538,
      "sha256": "1a08d6c52aa617f989e3c987c4d9ad96e4a60e5c71d62b2241b1977ce6575b34"
    }
  },
  {
    "id": "mdca.anomalydetectionpolicies.unusual-activities-by-user",
    "product": "mdca",
    "platform": null,
    "category": "Anomaly detection policy",
    "area": "Threat detection",
    "name": "MDCA Baseline - Unusual activities by user",
    "description": "Umbrella detection covering unusual multiple file downloads, unusual file share activity, unusual file deletion activity, unusual impersonated activity, unusual administrative activity, and (preview) unusual Power BI report sharing, multiple VM creation, multiple storage deletion, and unusual region for a cloud resource -- each compared against the user's own learned behavioral baseline.",
    "scope": null,
    "baseline_version": null,
    "enforcement": "mdca_built_in_policy",
    "vendor_severity": "Medium",
    "deployment_status": "Enabled by default",
    "confidence": "high",
    "sources": [
      "https://learn.microsoft.com/en-us/defender-cloud-apps/anomaly-detection-policy"
    ],
    "source": {
      "path": "DEFENDER_CLOUD_APPS/AnomalyDetectionPolicies/anomaly-detection-policies.yaml",
      "bytes": 10538,
      "sha256": "1a08d6c52aa617f989e3c987c4d9ad96e4a60e5c71d62b2241b1977ce6575b34"
    }
  },
  {
    "id": "mdca.clouddiscoverypolicies.cloud-discovery-anomaly-detection-default",
    "product": "mdca",
    "platform": null,
    "category": "Cloud Discovery anomaly detection policy",
    "area": "Shadow IT",
    "name": "MDCA Baseline - Cloud Discovery anomaly detection (default)",
    "description": "Scans all cloud discovery traffic logs for anomalies unrelated to any single app discovery policy -- e.g. a user who never used a given app suddenly uploading a very large volume of data to it, or an app receiving far more transactions than its historical baseline. Enabled out of the box; admins can only tune which continuous reports/streams it scopes to and the alert date window, not the underlying detection logic.",
    "scope": null,
    "baseline_version": null,
    "enforcement": "mdca_built_in_policy",
    "vendor_severity": "Medium",
    "deployment_status": "Enabled by default - no policy creation required; tune filters/scoping only",
    "confidence": "high",
    "sources": [
      "https://learn.microsoft.com/en-us/defender-cloud-apps/cloud-discovery-policies"
    ],
    "source": {
      "path": "DEFENDER_CLOUD_APPS/CloudDiscoveryPolicies/cloud-discovery-policies.yaml",
      "bytes": 5306,
      "sha256": "0094f15c13baa84714b6010178c0ce51215f79f076a6b5470f3827491a53a4b3"
    }
  },
  {
    "id": "mdca.clouddiscoverypolicies.new-high-risk-app-detected",
    "product": "mdca",
    "platform": null,
    "category": "App discovery policy",
    "area": "Shadow IT",
    "name": "MDCA Baseline - New high-risk app detected",
    "description": "Alerts when any newly discovered app with a cloud app catalog risk score in the 1-3 band (highest risk) is used in the organization, based on cloud discovery traffic logs. Risk score 1 = highest risk, 10 = lowest risk, computed from 90+ risk factors across general, security, compliance, and legal/privacy categories.",
    "scope": null,
    "baseline_version": null,
    "enforcement": "mdca_policy_document",
    "vendor_severity": "High",
    "deployment_status": "Not created by default - recommended baseline policy to create",
    "confidence": "medium",
    "sources": [
      "https://learn.microsoft.com/en-us/defender-cloud-apps/cloud-discovery-policies",
      "https://learn.microsoft.com/en-us/defender-cloud-apps/risk-score",
      "https://learn.microsoft.com/en-us/defender-cloud-apps/best-practices"
    ],
    "source": {
      "path": "DEFENDER_CLOUD_APPS/CloudDiscoveryPolicies/cloud-discovery-policies.yaml",
      "bytes": 5306,
      "sha256": "0094f15c13baa84714b6010178c0ce51215f79f076a6b5470f3827491a53a4b3"
    }
  },
  {
    "id": "mdca.clouddiscoverypolicies.non-compliant-app-detected",
    "product": "mdca",
    "platform": null,
    "category": "App discovery policy",
    "area": "Shadow IT",
    "name": "MDCA Baseline - Non-compliant app detected",
    "description": "Alerts when a newly discovered app fails common compliance certifications tracked in the cloud app catalog (e.g. lacks SOC 2 / ISO 27001 / HIPAA attestations relevant to your industry), so it can be reviewed before it becomes entrenched.",
    "scope": null,
    "baseline_version": null,
    "enforcement": "mdca_policy_document",
    "vendor_severity": "Medium",
    "deployment_status": "Not created by default - recommended baseline policy to create",
    "confidence": "flagged",
    "sources": [
      "https://learn.microsoft.com/en-us/defender-cloud-apps/best-practices",
      "https://learn.microsoft.com/en-us/defender-cloud-apps/risk-score"
    ],
    "source": {
      "path": "DEFENDER_CLOUD_APPS/CloudDiscoveryPolicies/cloud-discovery-policies.yaml",
      "bytes": 5306,
      "sha256": "0094f15c13baa84714b6010178c0ce51215f79f076a6b5470f3827491a53a4b3"
    }
  },
  {
    "id": "mdca.clouddiscoverypolicies.trending-or-high-volume-unsanctioned-app-usage",
    "product": "mdca",
    "platform": null,
    "category": "App discovery policy",
    "area": "Shadow IT",
    "name": "MDCA Baseline - Trending or high-volume unsanctioned app usage",
    "description": "Alerts when an app already tagged Unsanctioned crosses a volume threshold (users, uploaded/downloaded data, or transactions) in a single day, surfacing cases where a blocked-in-policy app is nonetheless growing in actual usage and may need an enforcement script pushed to the SWG/firewall.",
    "scope": null,
    "baseline_version": null,
    "enforcement": "mdca_policy_document",
    "vendor_severity": "Medium",
    "deployment_status": "Not created by default - recommended baseline policy to create",
    "confidence": "medium",
    "sources": [
      "https://learn.microsoft.com/en-us/defender-cloud-apps/cloud-discovery-policies",
      "https://learn.microsoft.com/en-us/defender-cloud-apps/best-practices"
    ],
    "source": {
      "path": "DEFENDER_CLOUD_APPS/CloudDiscoveryPolicies/cloud-discovery-policies.yaml",
      "bytes": 5306,
      "sha256": "0094f15c13baa84714b6010178c0ce51215f79f076a6b5470f3827491a53a4b3"
    }
  },
  {
    "id": "mdca.filepolicies.files-shared-externally-and-labeled-confidential",
    "product": "mdca",
    "platform": null,
    "category": "File policy",
    "area": "Information protection",
    "name": "MDCA Baseline - Files shared externally and labeled Confidential",
    "description": "Alerts (and optionally auto-remediates) when a file carrying a Microsoft Purview Information Protection \"Confidential\" sensitivity label is shared with anyone external to the org -- Microsoft's specific documented best practice for protecting labeled confidential data from leaving the tenant.",
    "scope": null,
    "baseline_version": null,
    "enforcement": "mdca_policy_document",
    "vendor_severity": "High",
    "deployment_status": "Not created by default - recommended baseline policy to create (retiring 2027-01-06)",
    "confidence": "high",
    "sources": [
      "https://learn.microsoft.com/en-us/defender-cloud-apps/best-practices",
      "https://learn.microsoft.com/en-us/defender-cloud-apps/data-protection-policies"
    ],
    "source": {
      "path": "DEFENDER_CLOUD_APPS/FilePolicies/file-policies.yaml",
      "bytes": 6398,
      "sha256": "494feb9b42cd2e9fd1e9ac1008bca4e3e2f9f32f35578be5adbbe725d5ec639f"
    }
  },
  {
    "id": "mdca.filepolicies.files-shared-externally-containing-sensitive-data",
    "product": "mdca",
    "platform": null,
    "category": "File policy",
    "area": "Information protection",
    "name": "MDCA Baseline - Files shared externally containing sensitive data",
    "description": "Alerts when a file shared with an external access level also matches a DLP content inspection expression (preset or custom, e.g. credit card / national ID patterns).",
    "scope": null,
    "baseline_version": null,
    "enforcement": "mdca_policy_document",
    "vendor_severity": "High",
    "deployment_status": "Not created by default - recommended baseline policy to create (retiring 2027-01-06)",
    "confidence": "high",
    "sources": [
      "https://learn.microsoft.com/en-us/defender-cloud-apps/data-protection-policies",
      "https://learn.microsoft.com/en-us/defender-cloud-apps/best-practices"
    ],
    "source": {
      "path": "DEFENDER_CLOUD_APPS/FilePolicies/file-policies.yaml",
      "bytes": 6398,
      "sha256": "494feb9b42cd2e9fd1e9ac1008bca4e3e2f9f32f35578be5adbbe725d5ec639f"
    }
  },
  {
    "id": "mdca.filepolicies.publicly-shared-files",
    "product": "mdca",
    "platform": null,
    "category": "File policy",
    "area": "Information protection",
    "name": "MDCA Baseline - Publicly shared files",
    "description": "Alerts on any file whose sharing level is Public (findable by anyone via internet search, not just an unauthenticated link) -- Microsoft's first documented file policy example.",
    "scope": null,
    "baseline_version": null,
    "enforcement": "mdca_policy_document",
    "vendor_severity": "High",
    "deployment_status": "Not created by default - recommended baseline policy to create (retiring 2027-01-06)",
    "confidence": "high",
    "sources": [
      "https://learn.microsoft.com/en-us/defender-cloud-apps/data-protection-policies"
    ],
    "source": {
      "path": "DEFENDER_CLOUD_APPS/FilePolicies/file-policies.yaml",
      "bytes": 6398,
      "sha256": "494feb9b42cd2e9fd1e9ac1008bca4e3e2f9f32f35578be5adbbe725d5ec639f"
    }
  },
  {
    "id": "mdca.filepolicies.quarantine-stale-shared-files",
    "product": "mdca",
    "platform": null,
    "category": "File policy",
    "area": "Information protection",
    "name": "MDCA Baseline - Quarantine stale shared files",
    "description": "Alerts on (and, on Google Workspace, can quarantine) files above private sharing level that have not been modified within a defined lookback window, surfacing forgotten-but-still-shared documents for cleanup.",
    "scope": null,
    "baseline_version": null,
    "enforcement": "mdca_policy_document",
    "vendor_severity": "Low",
    "deployment_status": "Not created by default - recommended baseline policy to create (retiring 2027-01-06)",
    "confidence": "high",
    "sources": [
      "https://learn.microsoft.com/en-us/defender-cloud-apps/data-protection-policies"
    ],
    "source": {
      "path": "DEFENDER_CLOUD_APPS/FilePolicies/file-policies.yaml",
      "bytes": 6398,
      "sha256": "494feb9b42cd2e9fd1e9ac1008bca4e3e2f9f32f35578be5adbbe725d5ec639f"
    }
  },
  {
    "id": "mdca.filepolicies.sensitive-file-extension-exposure",
    "product": "mdca",
    "platform": null,
    "category": "File policy",
    "area": "Information protection",
    "name": "MDCA Baseline - Sensitive file extension exposure",
    "description": "Alerts on files with extensions indicating credentials/key material (e.g. .pfx, .pem, .key) or other sensitive formats (e.g. .crt for certificates) that carry a shared or public access level, per Microsoft's documented example.",
    "scope": null,
    "baseline_version": null,
    "enforcement": "mdca_policy_document",
    "vendor_severity": "Medium",
    "deployment_status": "Not created by default - recommended baseline policy to create (retiring 2027-01-06)",
    "confidence": "high",
    "sources": [
      "https://learn.microsoft.com/en-us/defender-cloud-apps/data-protection-policies"
    ],
    "source": {
      "path": "DEFENDER_CLOUD_APPS/FilePolicies/file-policies.yaml",
      "bytes": 6398,
      "sha256": "494feb9b42cd2e9fd1e9ac1008bca4e3e2f9f32f35578be5adbbe725d5ec639f"
    }
  },
  {
    "id": "mdca.filepolicies.sharing-with-unauthorized-competitor-domains",
    "product": "mdca",
    "platform": null,
    "category": "File policy",
    "area": "Information protection",
    "name": "MDCA Baseline - Sharing with unauthorized/competitor domains",
    "description": "Alerts when a file is shared with accounts owned by a specific list of external domains (e.g. known competitors, or any domain not in an approved-partner allowlist).",
    "scope": null,
    "baseline_version": null,
    "enforcement": "mdca_policy_document",
    "vendor_severity": "High",
    "deployment_status": "Not created by default - recommended baseline policy to create (retiring 2027-01-06)",
    "confidence": "high",
    "sources": [
      "https://learn.microsoft.com/en-us/defender-cloud-apps/data-protection-policies"
    ],
    "source": {
      "path": "DEFENDER_CLOUD_APPS/FilePolicies/file-policies.yaml",
      "bytes": 6398,
      "sha256": "494feb9b42cd2e9fd1e9ac1008bca4e3e2f9f32f35578be5adbbe725d5ec639f"
    }
  },
  {
    "id": "mdca.oauthapppolicies.high-privilege-oauth-app-broadly-authorized",
    "product": "mdca",
    "platform": null,
    "category": "OAuth app policy",
    "area": "Threat detection",
    "name": "MDCA Baseline - High-privilege OAuth app broadly authorized",
    "description": "Alerts when an OAuth app requesting a high permission level (e.g. full mailbox access, full directory read/write) has been authorized by an unusually large number of users, which Microsoft's own worked example (app requiring high permission, authorized by 50+ users) uses to illustrate this exact policy pattern.",
    "scope": null,
    "baseline_version": null,
    "enforcement": "mdca_policy_document",
    "vendor_severity": "High",
    "deployment_status": "Not created by default - recommended baseline policy to create",
    "confidence": "medium",
    "sources": [
      "https://learn.microsoft.com/en-us/defender-cloud-apps/app-permission-policy",
      "https://learn.microsoft.com/en-us/defender-cloud-apps/best-practices"
    ],
    "source": {
      "path": "DEFENDER_CLOUD_APPS/OAuthAppPolicies/oauth-app-policies.yaml",
      "bytes": 6318,
      "sha256": "749b36c6cfc34d56224a7b0556769d08941ee41292c581470e5613671d685d5c"
    }
  },
  {
    "id": "mdca.oauthapppolicies.malicious-oauth-app-consent",
    "product": "mdca",
    "platform": null,
    "category": "OAuth app anomaly detection policy",
    "area": "Threat detection",
    "name": "MDCA Baseline - Malicious OAuth app consent",
    "description": "Detects and alerts when a potentially malicious OAuth app is authorized, using Microsoft security research and threat intelligence to identify known-malicious apps (often used as part of consent-phishing campaigns).",
    "scope": null,
    "baseline_version": null,
    "enforcement": "mdca_built_in_policy",
    "vendor_severity": "High",
    "deployment_status": "Enabled by default - built-in, cannot be created; scope/governance only",
    "confidence": "high",
    "sources": [
      "https://learn.microsoft.com/en-us/defender-cloud-apps/app-permission-policy"
    ],
    "source": {
      "path": "DEFENDER_CLOUD_APPS/OAuthAppPolicies/oauth-app-policies.yaml",
      "bytes": 6318,
      "sha256": "749b36c6cfc34d56224a7b0556769d08941ee41292c581470e5613671d685d5c"
    }
  },
  {
    "id": "mdca.oauthapppolicies.misleading-oauth-app-name",
    "product": "mdca",
    "platform": null,
    "category": "OAuth app anomaly detection policy",
    "area": "Threat detection",
    "name": "MDCA Baseline - Misleading OAuth app name",
    "description": "Detects OAuth apps whose display name uses look-alike characters (e.g. foreign letters resembling Latin letters) to impersonate a known, trusted app name.",
    "scope": null,
    "baseline_version": null,
    "enforcement": "mdca_built_in_policy",
    "vendor_severity": "High",
    "deployment_status": "Enabled by default - built-in, cannot be created; scope/governance only",
    "confidence": "high",
    "sources": [
      "https://learn.microsoft.com/en-us/defender-cloud-apps/app-permission-policy"
    ],
    "source": {
      "path": "DEFENDER_CLOUD_APPS/OAuthAppPolicies/oauth-app-policies.yaml",
      "bytes": 6318,
      "sha256": "749b36c6cfc34d56224a7b0556769d08941ee41292c581470e5613671d685d5c"
    }
  },
  {
    "id": "mdca.oauthapppolicies.misleading-publisher-name-for-an-oauth-app",
    "product": "mdca",
    "platform": null,
    "category": "OAuth app anomaly detection policy",
    "area": "Threat detection",
    "name": "MDCA Baseline - Misleading publisher name for an OAuth app",
    "description": "Detects OAuth apps whose publisher name uses look-alike characters to impersonate a known, trusted publisher.",
    "scope": null,
    "baseline_version": null,
    "enforcement": "mdca_built_in_policy",
    "vendor_severity": "High",
    "deployment_status": "Enabled by default - built-in, cannot be created; scope/governance only",
    "confidence": "high",
    "sources": [
      "https://learn.microsoft.com/en-us/defender-cloud-apps/app-permission-policy"
    ],
    "source": {
      "path": "DEFENDER_CLOUD_APPS/OAuthAppPolicies/oauth-app-policies.yaml",
      "bytes": 6318,
      "sha256": "749b36c6cfc34d56224a7b0556769d08941ee41292c581470e5613671d685d5c"
    }
  },
  {
    "id": "mdca.oauthapppolicies.oauth-application-activity-from-an-unknown-isp",
    "product": "mdca",
    "platform": null,
    "category": "OAuth app anomaly detection policy",
    "area": "Threat detection",
    "name": "MDCA Baseline - OAuth application activity from an unknown ISP",
    "description": "Detects an OAuth app connecting to cloud applications from an ISP uncommon for that app, which can indicate a compromised app being used maliciously. Migrated to Microsoft's dynamic threat detection model in June 2025; if governance actions or email notifications were previously configured on the legacy policy name, they must be re-applied to the renamed policy.",
    "scope": null,
    "baseline_version": null,
    "enforcement": "mdca_built_in_policy",
    "vendor_severity": "Medium",
    "deployment_status": "Enabled by default under the dynamic threat detection model (June 2025+); formerly named 'Unusual ISP for an OAuth app'",
    "confidence": "high",
    "sources": [
      "https://learn.microsoft.com/en-us/defender-cloud-apps/anomaly-detection-policy"
    ],
    "source": {
      "path": "DEFENDER_CLOUD_APPS/OAuthAppPolicies/oauth-app-policies.yaml",
      "bytes": 6318,
      "sha256": "749b36c6cfc34d56224a7b0556769d08941ee41292c581470e5613671d685d5c"
    }
  },
  {
    "id": "mdca.oauthapppolicies.suspicious-oauth-app-file-download-activities",
    "product": "mdca",
    "platform": null,
    "category": "OAuth app anomaly detection policy",
    "area": "Threat detection",
    "name": "MDCA Baseline - Suspicious OAuth app file download activities",
    "description": "Alerts when an OAuth app downloads multiple files from SharePoint or OneDrive in a pattern unusual for the authorizing user, which may indicate the connected account is compromised.",
    "scope": null,
    "baseline_version": null,
    "enforcement": "mdca_built_in_policy",
    "vendor_severity": "Medium",
    "deployment_status": "Enabled by default - built-in, cannot be created; scope/governance only",
    "confidence": "high",
    "sources": [
      "https://learn.microsoft.com/en-us/defender-cloud-apps/anomaly-detection-policy",
      "https://learn.microsoft.com/en-us/defender-cloud-apps/app-permission-policy"
    ],
    "source": {
      "path": "DEFENDER_CLOUD_APPS/OAuthAppPolicies/oauth-app-policies.yaml",
      "bytes": 6318,
      "sha256": "749b36c6cfc34d56224a7b0556769d08941ee41292c581470e5613671d685d5c"
    }
  },
  {
    "id": "mdca.oauthapppolicies.unverified-publisher-requesting-mail-file-access",
    "product": "mdca",
    "platform": null,
    "category": "OAuth app policy",
    "area": "Threat detection",
    "name": "MDCA Baseline - Unverified publisher requesting mail/file access",
    "description": "Alerts on OAuth apps whose publisher is not Microsoft 365 Certified / publisher-verified and which request read access to mail or files, using the app catalog's Community use (common / uncommon / rare) signal to prioritize apps that are both rare in the tenant and high-permission -- MS calls this combination out explicitly as a triage aid.",
    "scope": null,
    "baseline_version": null,
    "enforcement": "mdca_policy_document",
    "vendor_severity": "High",
    "deployment_status": "Not created by default - recommended baseline policy to create",
    "confidence": "medium",
    "sources": [
      "https://learn.microsoft.com/en-us/defender-cloud-apps/app-permission-policy",
      "https://learn.microsoft.com/en-us/defender-cloud-apps/manage-app-permissions"
    ],
    "source": {
      "path": "DEFENDER_CLOUD_APPS/OAuthAppPolicies/oauth-app-policies.yaml",
      "bytes": 6318,
      "sha256": "749b36c6cfc34d56224a7b0556769d08941ee41292c581470e5613671d685d5c"
    }
  },
  {
    "id": "mdca.sessionpolicies.block-download-of-sensitive-files-on-unmanaged-devices",
    "product": "mdca",
    "platform": null,
    "category": "Session policy",
    "area": "Conditional Access",
    "name": "MDCA Baseline - Block download of sensitive files on unmanaged devices",
    "description": "Blocks download of files carrying a Confidential/Highly Confidential Microsoft Purview sensitivity label (or matching a defined extension list) when the session originates from a device not tagged as compliant/hybrid-Azure-AD-joined/managed. This is Microsoft's headline example use case for session policies in the best-practices guide.",
    "scope": null,
    "baseline_version": null,
    "enforcement": "mdca_policy_document",
    "vendor_severity": "High",
    "deployment_status": "Not created by default - recommended baseline policy to create",
    "confidence": "high",
    "sources": [
      "https://learn.microsoft.com/en-us/defender-cloud-apps/session-policy-aad",
      "https://learn.microsoft.com/en-us/defender-cloud-apps/best-practices"
    ],
    "source": {
      "path": "DEFENDER_CLOUD_APPS/SessionPolicies/session-policies.yaml",
      "bytes": 7823,
      "sha256": "1b2ca9492a7f7ad1645b54848260f91e13a5556623d2b29c89475eece48a93f5"
    }
  },
  {
    "id": "mdca.sessionpolicies.block-malware-on-upload-or-download",
    "product": "mdca",
    "platform": null,
    "category": "Session policy",
    "area": "Conditional Access",
    "name": "MDCA Baseline - Block malware on upload or download",
    "description": "Scans files in-session for malware using Microsoft's threat intelligence engine and blocks the upload/download when malware is detected.",
    "scope": null,
    "baseline_version": null,
    "enforcement": "mdca_policy_document",
    "vendor_severity": "High",
    "deployment_status": "Not created by default - recommended baseline policy to create",
    "confidence": "high",
    "sources": [
      "https://learn.microsoft.com/en-us/defender-cloud-apps/session-policy-aad"
    ],
    "source": {
      "path": "DEFENDER_CLOUD_APPS/SessionPolicies/session-policies.yaml",
      "bytes": 7823,
      "sha256": "1b2ca9492a7f7ad1645b54848260f91e13a5556623d2b29c89475eece48a93f5"
    }
  },
  {
    "id": "mdca.sessionpolicies.block-upload-of-unlabeled-sensitive-content",
    "product": "mdca",
    "platform": null,
    "category": "Session policy",
    "area": "Conditional Access",
    "name": "MDCA Baseline - Block upload of unlabeled sensitive content",
    "description": "Blocks upload of files whose content matches a DLP-sensitive content pattern (e.g. national ID / SSN / credit card numbers) unless the file already carries the required confidentiality sensitivity label -- Microsoft's documented example for \"Protect uploads of sensitive files.\"",
    "scope": null,
    "baseline_version": null,
    "enforcement": "mdca_policy_document",
    "vendor_severity": "High",
    "deployment_status": "Not created by default - recommended baseline policy to create",
    "confidence": "high",
    "sources": [
      "https://learn.microsoft.com/en-us/defender-cloud-apps/session-policy-aad"
    ],
    "source": {
      "path": "DEFENDER_CLOUD_APPS/SessionPolicies/session-policies.yaml",
      "bytes": 7823,
      "sha256": "1b2ca9492a7f7ad1645b54848260f91e13a5556623d2b29c89475eece48a93f5"
    }
  },
  {
    "id": "mdca.sessionpolicies.monitor-sessions-with-external-users",
    "product": "mdca",
    "platform": null,
    "category": "Session policy",
    "area": "Conditional Access",
    "name": "MDCA Baseline - Monitor sessions with external users",
    "description": "Monitors (without blocking) session activity between internal and external collaborators in sanctioned apps, and by default notifies the external/internal user that the session is being monitored, as an explicit deterrent + audit trail for external collaboration.",
    "scope": null,
    "baseline_version": null,
    "enforcement": "mdca_policy_document",
    "vendor_severity": "Low",
    "deployment_status": "Not created by default - recommended baseline policy to create",
    "confidence": "high",
    "sources": [
      "https://learn.microsoft.com/en-us/defender-cloud-apps/session-policy-aad",
      "https://learn.microsoft.com/en-us/defender-cloud-apps/best-practices"
    ],
    "source": {
      "path": "DEFENDER_CLOUD_APPS/SessionPolicies/session-policies.yaml",
      "bytes": 7823,
      "sha256": "1b2ca9492a7f7ad1645b54848260f91e13a5556623d2b29c89475eece48a93f5"
    }
  },
  {
    "id": "mdca.sessionpolicies.protect-label-downloads-of-sensitive-files-on-unmanaged-devices",
    "product": "mdca",
    "platform": null,
    "category": "Session policy",
    "area": "Conditional Access",
    "name": "MDCA Baseline - Protect (label) downloads of sensitive files on unmanaged devices",
    "description": "For orgs that need to permit some download rather than blocking outright, applies a Microsoft Purview sensitivity label (with encryption) to files on download from unmanaged devices, so the downloaded copy stays protected regardless of where it ends up. Requires Purview Information Protection integration and labels configured with encryption.",
    "scope": null,
    "baseline_version": null,
    "enforcement": "mdca_policy_document",
    "vendor_severity": "Medium",
    "deployment_status": "Not created by default - recommended baseline policy to create",
    "confidence": "high",
    "sources": [
      "https://learn.microsoft.com/en-us/defender-cloud-apps/session-policy-aad"
    ],
    "source": {
      "path": "DEFENDER_CLOUD_APPS/SessionPolicies/session-policies.yaml",
      "bytes": 7823,
      "sha256": "1b2ca9492a7f7ad1645b54848260f91e13a5556623d2b29c89475eece48a93f5"
    }
  },
  {
    "id": "mdca.sessionpolicies.require-step-up-authentication-for-sensitive-activities",
    "product": "mdca",
    "platform": null,
    "category": "Session policy",
    "area": "Conditional Access",
    "name": "MDCA Baseline - Require step-up authentication for sensitive activities",
    "description": "Redirects the session back to Microsoft Entra Conditional Access for re-evaluation (e.g. to enforce MFA or a device-compliance check via an Entra authentication context) whenever a sensitive activity, such as downloading a highly confidential file, is attempted mid-session.",
    "scope": null,
    "baseline_version": null,
    "enforcement": "mdca_policy_document",
    "vendor_severity": "Medium",
    "deployment_status": "Not created by default - recommended baseline policy to create",
    "confidence": "medium",
    "sources": [
      "https://learn.microsoft.com/en-us/defender-cloud-apps/session-policy-aad"
    ],
    "source": {
      "path": "DEFENDER_CLOUD_APPS/SessionPolicies/session-policies.yaml",
      "bytes": 7823,
      "sha256": "1b2ca9492a7f7ad1645b54848260f91e13a5556623d2b29c89475eece48a93f5"
    }
  },
  {
    "id": "mde.portal.alert-suppression-rules",
    "product": "mde",
    "platform": null,
    "category": "Alert suppression",
    "area": "Microsoft Defender portal, created from an existing alert (\"Create suppression rule\"), optionally scoped to a device group",
    "name": "Alert suppression rules",
    "description": "Suppression rules exist to quiet known-benign, recurring alerts (internal scanning tools, approved admin scripts, etc.). Because the whole point is to match your own environment's false positives, there is no generic recommended rule set -- only the capability and the caution that over-broad suppression can hide real detections.",
    "scope": null,
    "baseline_version": null,
    "enforcement": "portal_manifest",
    "recommended_value": null,
    "confidence": "org-specific-no-baseline-value",
    "sources": [
      "https://learn.microsoft.com/en-us/defender-endpoint/manage-alerts"
    ],
    "source": {
      "path": "DEFENDER_ENDPOINT/PortalConfigured/mde-portal-settings.yaml",
      "bytes": 11547,
      "sha256": "c30aa1cd38e4d2ae719474f0489bd274ef4f29cfc3b2045dbf76ad9e836ffc1e"
    }
  },
  {
    "id": "mde.portal.automation-level-full",
    "product": "mde",
    "platform": null,
    "category": "Automated investigation and remediation",
    "area": "Microsoft Defender portal > Settings > Endpoints > Advanced features / device group automation level",
    "name": "Automated investigation & remediation (AIR) automation level",
    "description": "Microsoft's automation-levels documentation states \"Microsoft recommends using full automation\" for AIR, and cites data showing full-automation customers had 40% more high-confidence malware samples removed than customers on lower automation levels. Automation level can be set tenant-wide or scoped per device group for a staged rollout.",
    "scope": null,
    "baseline_version": null,
    "enforcement": "portal_manifest",
    "recommended_value": "Full (remediate threats automatically)",
    "confidence": "microsoft-documented",
    "sources": [
      "https://learn.microsoft.com/en-us/defender-endpoint/automation-levels",
      "https://learn.microsoft.com/en-us/defender-endpoint/configure-automated-investigations-remediation"
    ],
    "source": {
      "path": "DEFENDER_ENDPOINT/PortalConfigured/mde-portal-settings.yaml",
      "bytes": 11547,
      "sha256": "c30aa1cd38e4d2ae719474f0489bd274ef4f29cfc3b2045dbf76ad9e836ffc1e"
    }
  },
  {
    "id": "mde.portal.custom-network-indicators",
    "product": "mde",
    "platform": null,
    "category": "Advanced features",
    "area": "Microsoft Defender portal > Settings > Endpoints > General > Advanced features",
    "name": "Custom network indicators (advanced feature)",
    "description": "This toggle is a documented prerequisite for IP/domain/URL indicators (see the indicators-allow-block entry below) to actually be enforced on devices; without it, indicators you create are stored but not acted on.",
    "scope": null,
    "baseline_version": null,
    "enforcement": "portal_manifest",
    "recommended_value": "On",
    "confidence": "microsoft-documented",
    "sources": [
      "https://learn.microsoft.com/en-us/defender-endpoint/indicator-ip-domain"
    ],
    "source": {
      "path": "DEFENDER_ENDPOINT/PortalConfigured/mde-portal-settings.yaml",
      "bytes": 11547,
      "sha256": "c30aa1cd38e4d2ae719474f0489bd274ef4f29cfc3b2045dbf76ad9e836ffc1e"
    }
  },
  {
    "id": "mde.portal.device-tagging-and-groups",
    "product": "mde",
    "platform": null,
    "category": "Device tagging & groups",
    "area": "Microsoft Defender portal > Settings > Endpoints > Device groups / Tags; tags can also be pushed from Intune via a custom OMA-URI profile",
    "name": "Device tagging and device groups",
    "description": "Device groups gate role-based access, automation level overrides, and scoped policy assignment (including alert suppression and remediation level); tags feed the matching rules that populate those groups. Both are entirely dependent on an org's own team/asset structure, so there is no baseline value to assert here -- this repo documents that the capability exists and interacts with automation-level-full and alert-suppression-rules (below).",
    "scope": null,
    "baseline_version": null,
    "enforcement": "portal_manifest",
    "recommended_value": null,
    "confidence": "org-specific-no-baseline-value",
    "sources": [
      "https://learn.microsoft.com/en-us/defender-endpoint/machine-tags"
    ],
    "source": {
      "path": "DEFENDER_ENDPOINT/PortalConfigured/mde-portal-settings.yaml",
      "bytes": 11547,
      "sha256": "c30aa1cd38e4d2ae719474f0489bd274ef4f29cfc3b2045dbf76ad9e836ffc1e"
    }
  },
  {
    "id": "mde.portal.edr-in-block-mode",
    "product": "mde",
    "platform": null,
    "category": "Advanced features",
    "area": "Microsoft Defender portal > Settings > Endpoints > General > Advanced features (tenant-wide); Intune CSP (Configuration/PassiveRemediation) for per-device-group targeting",
    "name": "EDR in block mode",
    "description": "Microsoft documents EDR in block mode as primarily recommended for devices running Microsoft Defender Antivirus in passive mode (a non-Microsoft AV is the active/primary product), where it lets Defender remediate post-breach artifacts the primary AV missed. Microsoft's Threat & Vulnerability Management surfaces a security recommendation to turn it on when it isn't already enabled. We did not author a Settings Catalog JSON for the per-device-group targeting path: Microsoft's own docs point to a custom Intune CSP/OMA-URI profile (Defender CSP Configuration/PassiveRemediation) rather than a native Settings Catalog template, and we could not independently confirm a Graph settingDefinitionId for it the way we could for the settings in IntuneDelivered/ (see IntuneDelivered README).",
    "scope": null,
    "baseline_version": null,
    "enforcement": "portal_manifest",
    "recommended_value": "On",
    "confidence": "microsoft-documented",
    "sources": [
      "https://learn.microsoft.com/en-us/defender-endpoint/edr-in-block-mode"
    ],
    "source": {
      "path": "DEFENDER_ENDPOINT/PortalConfigured/mde-portal-settings.yaml",
      "bytes": 11547,
      "sha256": "c30aa1cd38e4d2ae719474f0489bd274ef4f29cfc3b2045dbf76ad9e836ffc1e"
    }
  },
  {
    "id": "mde.portal.edr-onboarding-sample-sharing-telemetry",
    "product": "mde",
    "platform": null,
    "category": "EDR onboarding (Intune-capable, not templated here)",
    "area": "Intune > Endpoint security > Endpoint detection and response profile (admin center UI); underlying CSP: WindowsAdvancedThreatProtection (Onboarding, Configuration/SampleSharing, Configuration/TelemetryReportingFrequency)",
    "name": "EDR onboarding, sample sharing, and telemetry reporting frequency",
    "description": "Onboarding itself IS delivered via an Intune Settings Catalog-shaped \"Endpoint detection and response\" profile, so in principle it belongs in IntuneDelivered/ -- but its payload is a per-tenant onboarding package generated by your own Defender portal (Settings > Endpoints > Onboarding) and has no meaningful generic value to check into a shared baseline repo. We also could not independently confirm the Graph settingDefinitionId strings for the SampleSharing / TelemetryReportingFrequency settings the way we confirmed the identifiers used in IntuneDelivered/ against a real export elsewhere in this repo, so we're documenting this here rather than publishing an unverified JSON shape. Configure through the Intune admin center UI; pull your onboarding blob from the Defender portal per tenant.",
    "scope": null,
    "baseline_version": null,
    "enforcement": "portal_manifest",
    "recommended_value": "Onboard all in-scope device groups; leave Sample sharing and Telemetry reporting frequency at their platform defaults unless Microsoft support advises otherwise",
    "confidence": "common-practice-not-mandated",
    "sources": [
      "https://learn.microsoft.com/en-us/windows/client-management/mdm/windowsadvancedthreatprotection-csp",
      "https://learn.microsoft.com/en-us/defender-endpoint/configure-endpoints-mdm"
    ],
    "source": {
      "path": "DEFENDER_ENDPOINT/PortalConfigured/mde-portal-settings.yaml",
      "bytes": 11547,
      "sha256": "c30aa1cd38e4d2ae719474f0489bd274ef4f29cfc3b2045dbf76ad9e836ffc1e"
    }
  },
  {
    "id": "mde.portal.exploit-protection-xml",
    "product": "mde",
    "platform": null,
    "category": "Exploit protection (not templated)",
    "area": "Intune > Endpoint security > Attack surface reduction profile > Exploit protection XML (imported), generated per-environment via Get-ProcessMitigation / the Windows Security app",
    "name": "Exploit protection (system and program mitigations)",
    "description": "Exploit protection is deployed as an XML export of process-mitigation settings, not discrete named toggles, and Microsoft does not publish one canonical \"recommended\" XML. Windows 10/11 already apply OS-level exploit mitigations (DEP, ASLR, CFG, SEHOP, etc.) by default at the system level; program-specific overrides are meant to be built from your own application inventory using Get-ProcessMitigation/Set-ProcessMitigation/ConvertTo-ProcessMitigationPolicy and piloted before deployment. We deliberately did not fabricate an XML baseline here -- doing so would mean asserting per-application mitigation choices we have no grounding for.",
    "scope": null,
    "baseline_version": null,
    "enforcement": "portal_manifest",
    "recommended_value": null,
    "confidence": "org-specific-no-baseline-value",
    "sources": [
      "https://learn.microsoft.com/en-us/defender-endpoint/enable-exploit-protection"
    ],
    "source": {
      "path": "DEFENDER_ENDPOINT/PortalConfigured/mde-portal-settings.yaml",
      "bytes": 11547,
      "sha256": "c30aa1cd38e4d2ae719474f0489bd274ef4f29cfc3b2045dbf76ad9e836ffc1e"
    }
  },
  {
    "id": "mde.portal.indicators-allow-block",
    "product": "mde",
    "platform": null,
    "category": "Indicators",
    "area": "Microsoft Defender portal > Settings > Endpoints > Indicators (under Rules), optionally scoped to device group(s)",
    "name": "Indicators (file hash, IP, URL/domain, certificate) allow/block lists",
    "description": "Indicators are how you allow-list or block specific artifacts (known-bad IOCs, or false-positive overrides for your own signed/internal tooling). There is no universal \"recommended\" indicator list -- content is entirely organization- and threat-intel-specific. This repo documents the capability and its prerequisite (custom-network-indicators, above) rather than asserting example entries.",
    "scope": null,
    "baseline_version": null,
    "enforcement": "portal_manifest",
    "recommended_value": null,
    "confidence": "org-specific-no-baseline-value",
    "sources": [
      "https://learn.microsoft.com/en-us/defender-endpoint/indicator-ip-domain",
      "https://learn.microsoft.com/en-us/defender-endpoint/indicators-overview"
    ],
    "source": {
      "path": "DEFENDER_ENDPOINT/PortalConfigured/mde-portal-settings.yaml",
      "bytes": 11547,
      "sha256": "c30aa1cd38e4d2ae719474f0489bd274ef4f29cfc3b2045dbf76ad9e836ffc1e"
    }
  },
  {
    "id": "mde.portal.web-content-filtering",
    "product": "mde",
    "platform": null,
    "category": "Web content filtering",
    "area": "Microsoft Defender portal > Settings > Endpoints > Web content filtering, scoped to device group(s); requires Network Protection enabled in block mode on the device",
    "name": "Web content filtering",
    "description": "Web content filtering blocks browsing by category (e.g. adult content, legal liability categories) and depends on Network Protection already being enabled in block mode -- see Win - MDE - ES - Defender Antivirus - D - Core Protection Configuration - v1.0.json in IntuneDelivered/, which sets that prerequisite. Which categories to block is a policy/HR/legal decision specific to each org, so no category list is asserted here.",
    "scope": null,
    "baseline_version": null,
    "enforcement": "portal_manifest",
    "recommended_value": null,
    "confidence": "org-specific-no-baseline-value",
    "sources": [
      "https://learn.microsoft.com/en-us/defender-endpoint/web-content-filtering",
      "https://learn.microsoft.com/en-us/defender-endpoint/enable-network-protection"
    ],
    "source": {
      "path": "DEFENDER_ENDPOINT/PortalConfigured/mde-portal-settings.yaml",
      "bytes": 11547,
      "sha256": "c30aa1cd38e4d2ae719474f0489bd274ef4f29cfc3b2045dbf76ad9e836ffc1e"
    }
  },
  {
    "id": "mde.windows.settingscatalog.win-mde-es-attack-surface-reduction-d-asr-rules-and-controlled-folder-access",
    "product": "mde",
    "platform": "windows",
    "category": "Settings catalog profile",
    "area": "ES - Attack Surface Reduction",
    "name": "Win - MDE - ES - Attack Surface Reduction - D - ASR Rules and Controlled Folder Access",
    "description": "Attack surface reduction (ASR) rules and Controlled folder access (CFA), Windows workstations. Standard protection rules (Microsoft's own baseline-safe subset) are set to Block per Microsoft's documented guidance that these 'can typically be enabled in Block or Warn mode without testing'. All other ASR rules are set to Audit -- Microsoft does NOT publish a per-rule recommended mode for these; its guidance is to pilot every non-standard rule in Audit mode, review triggered events per ring, then promote to Block/Warn. DO NOT bulk-flip this policy to Block without running that audit-mode evaluation against your own environment first. CFA is set to Audit Mode, matching Microsoft's documented recommendation to run CFA in Audit before Block. 'Block Webshell creation for Servers' is intentionally excluded -- Microsoft documents it as Exchange-server-only (n/a for workstations) and warns against setting it to any value other than Not Configured outside that scenario; see the DEFENDER_ENDPOINT README for a server-role ASR note. Sources: https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-configure https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference https://learn.microsoft.com/en-us/defender-endpoint/enable-controlled-folders",
    "scope": "device",
    "baseline_version": "1.0",
    "enforcement": "intune_profile",
    "graph_type": "deviceManagementConfigurationPolicy",
    "settings_count": 2,
    "sources": [],
    "source": {
      "path": "DEFENDER_ENDPOINT/IntuneDelivered/WINDOWS/SettingsCatalog/Win - MDE - ES - Attack Surface Reduction - D - ASR Rules and Controlled Folder Access - v1.0.json",
      "bytes": 24142,
      "sha256": "4d049ca28499cb3daf3e3a0e9719c6e691b68e9c0a588e921c669f45d005ed99"
    }
  },
  {
    "id": "mde.windows.settingscatalog.win-mde-es-defender-antivirus-d-core-protection-configuration",
    "product": "mde",
    "platform": "windows",
    "category": "Settings catalog profile",
    "area": "ES - Defender Antivirus",
    "name": "Win - MDE - ES - Defender Antivirus - D - Core Protection Configuration",
    "description": "Microsoft Defender Antivirus core protection settings for Windows workstations, scoped deliberately to the subset of settings that have an explicit, documented Microsoft recommendation (cloud-delivered protection, sample submission, PUA protection, real-time/behavior/IOAV/on-access/script/archive scanning, network protection in block mode, and DisableLocalAdminMerge, which Microsoft's own docs say to set to true whenever Intune manages Defender settings). Cloud Block Level is set to 'High' (CSP value 2): Microsoft documents four levels (Not configured/Default, High, High Plus, Zero Tolerance) but does not mandate one as *the* recommendation -- High is offered here as a defined, documented level that is more aggressive than the default without the extra false-positive/performance cost Microsoft attributes to High Plus/Zero Tolerance; treat this one value as a judgment call, not a verbatim Microsoft mandate, and reconsider it for your own false-positive tolerance. Scan-scheduling and CPU-throttling settings (AvgCpuLoadFactor, ScheduleQuickScanTime, CloudExtendedTimeout, SignatureUpdateInterval, catch-up scan toggles, low-CPU priority) are intentionally NOT included here -- Microsoft does not publish a single recommended value for these operational/performance-tuning knobs, so they are left to each org's own operational judgment rather than asserted as a security baseline. Sources: https://learn.microsoft.com/en-us/defender-endpoint/cloud-protection-microsoft-antivirus-sample-submission https://learn.microsoft.com/en-us/defender-endpoint/specify-cloud-protection-level-microsoft-defender-antivirus https://learn.microsoft.com/en-us/defender-endpoint/detect-block-potentially-unwanted-apps-microsoft-defender-antivirus https://learn.microsoft.com/en-us/defender-endpoint/enable-network-protection https://learn.microsoft.com/en-us/defender-endpoint/manage-tamper-protection-intune https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-defender https://learn.microsoft.com/en-us/defender-endpoint/prevent-changes-to-security-settings-with-tamper-protection",
    "scope": "device",
    "baseline_version": "1.0",
    "enforcement": "intune_profile",
    "graph_type": "deviceManagementConfigurationPolicy",
    "settings_count": 13,
    "sources": [],
    "source": {
      "path": "DEFENDER_ENDPOINT/IntuneDelivered/WINDOWS/SettingsCatalog/Win - MDE - ES - Defender Antivirus - D - Core Protection Configuration - v1.0.json",
      "bytes": 20966,
      "sha256": "98f1f9303a7f659539fb79f53f8e6e6e514964e0621c1251decdbdbc9e1cb624"
    }
  },
  {
    "id": "mde.windows.settingscatalog.win-mde-es-windows-security-experience-d-tamper-protection",
    "product": "mde",
    "platform": "windows",
    "category": "Settings catalog profile",
    "area": "ES - Windows Security Experience",
    "name": "Win - MDE - ES - Windows Security Experience - D - Tamper Protection",
    "description": "Turns on Tamper Protection (device) so Defender security settings (real-time protection, cloud protection, behavior monitoring, IOAV, automatic threat actions, AV exclusions under the documented conditions) cannot be disabled or changed locally, including by malware attempting to blind Defender during an attack. Microsoft's own guidance: 'Built-in protection includes turning tamper protection on by default' for enterprise tenants, and Microsoft Defender Vulnerability Management explicitly recommends turning it on where it isn't already. Configured here via Intune Endpoint Security > Antivirus > profile 'Windows Security Experience' > Defender > 'Tamper protection (device)' = On, per Microsoft's documented steps. CONFIDENCE NOTE: unlike the ASR Rules and Antivirus Core Protection Configuration policies in this folder -- whose settingDefinitionId / settingInstanceTemplateId / settingValueTemplateId values were copied verbatim from a real, already-exported Settings Catalog policy in this repo's INTUNE/ tree -- Microsoft's public documentation for this setting describes only the admin-center UI path ('Defender > TamperProtection'), not the underlying Graph settingDefinitionId. The identifier below, 'device_vendor_msft_defender_configuration_tamperprotection', is inferred by pattern-matching the confirmed-real sibling IDs in the same device_vendor_msft_defender_configuration_* namespace (disablelocaladminmerge, meteredconnectionupdates, both seen in a real export in INTUNE/), not independently confirmed against Graph metadata. Verify this against your own tenant's /deviceManagement/configurationSettings before relying on it, or configure Tamper Protection through the Intune admin center UI (Endpoint Security > Antivirus > Windows Security Experience) instead of importing this file directly. templateReference is omitted for the same reason -- the 'Windows Security Experience' endpoint security template's GUID was not independently confirmed. Sources: https://learn.microsoft.com/en-us/defender-endpoint/manage-tamper-protection-intune https://learn.microsoft.com/en-us/defender-endpoint/prevent-changes-to-security-settings-with-tamper-protection",
    "scope": "device",
    "baseline_version": "1.0",
    "enforcement": "intune_profile",
    "graph_type": "deviceManagementConfigurationPolicy",
    "settings_count": 1,
    "sources": [],
    "source": {
      "path": "DEFENDER_ENDPOINT/IntuneDelivered/WINDOWS/SettingsCatalog/Win - MDE - ES - Windows Security Experience - D - Tamper Protection - v1.0.json",
      "bytes": 3387,
      "sha256": "7e4d1553b3013ac6d7d4c303a2f33d23db2b67f8cda4b17cd0d618a5e5f2dc73"
    }
  },
  {
    "id": "mdo.exchange-online-policy.antimalware",
    "product": "mdo",
    "platform": null,
    "category": "Exchange Online policy",
    "area": null,
    "name": "Anti Malware",
    "description": "Idempotently creates/updates a custom anti-malware policy matching Microsoft's recommended baseline for all cloud mailboxes (EOP, applies with or without MDO).",
    "scope": null,
    "baseline_version": null,
    "enforcement": "powershell_script",
    "tiers": null,
    "cmdlets": [
      "New-MalwareFilterPolicy",
      "Set-MalwareFilterPolicy",
      "New-MalwareFilterRule",
      "Set-MalwareFilterRule",
      "Set-StrictMode"
    ],
    "sources": [
      "https://learn.microsoft.com/en-us/defender-office-365/recommended-settings-for-eop-and-office365",
      "https://learn.microsoft.com/en-us/defender-office-365/anti-malware-protection-about#common-attachments-filter-in-anti-malware-policies"
    ],
    "source": {
      "path": "DEFENDER_O365/Policies/AntiMalware.ps1",
      "bytes": 5170,
      "sha256": "9cfdee67f864b12a4597ba05a9ac7de28b5a875f71f3c69bebf91339f516e5db"
    }
  },
  {
    "id": "mdo.exchange-online-policy.antiphishing",
    "product": "mdo",
    "platform": null,
    "category": "Exchange Online policy",
    "area": null,
    "name": "Anti Phishing",
    "description": "Idempotently creates/updates a custom anti-phishing policy matching Microsoft's recommended Standard or Strict baseline, including MDO impersonation protection.",
    "scope": null,
    "baseline_version": null,
    "enforcement": "powershell_script",
    "tiers": [
      "Standard",
      "Strict"
    ],
    "cmdlets": [
      "New-AntiPhishPolicy",
      "Set-AntiPhishPolicy",
      "New-AntiPhishRule",
      "Set-AntiPhishRule",
      "Set-StrictMode"
    ],
    "sources": [
      "https://learn.microsoft.com/en-us/defender-office-365/recommended-settings-for-eop-and-office365"
    ],
    "source": {
      "path": "DEFENDER_O365/Policies/AntiPhishing.ps1",
      "bytes": 8796,
      "sha256": "08337711d4eb5ecb3072e66032e17d15920028a4cd3ab42ac334ff22fe6df138"
    }
  },
  {
    "id": "mdo.exchange-online-policy.antispaminbound",
    "product": "mdo",
    "platform": null,
    "category": "Exchange Online policy",
    "area": null,
    "name": "Anti Spam Inbound",
    "description": "Idempotently creates/updates a custom inbound anti-spam (content filter) policy matching Microsoft's recommended Standard or Strict baseline.",
    "scope": null,
    "baseline_version": null,
    "enforcement": "powershell_script",
    "tiers": [
      "Standard",
      "Strict"
    ],
    "cmdlets": [
      "New-HostedContentFilterPolicy",
      "Set-HostedContentFilterPolicy",
      "New-HostedContentFilterRule",
      "Set-HostedContentFilterRule",
      "Set-StrictMode"
    ],
    "sources": [
      "https://learn.microsoft.com/en-us/defender-office-365/recommended-settings-for-eop-and-office365"
    ],
    "source": {
      "path": "DEFENDER_O365/Policies/AntiSpamInbound.ps1",
      "bytes": 7204,
      "sha256": "196a7403e988711ee760dbe46376243dbf80a1e82ea4a03e8dbcf0ae835d63c9"
    }
  },
  {
    "id": "mdo.exchange-online-policy.antispamoutbound",
    "product": "mdo",
    "platform": null,
    "category": "Exchange Online policy",
    "area": null,
    "name": "Anti Spam Outbound",
    "description": "Idempotently creates/updates a custom outbound anti-spam policy matching Microsoft's recommended Standard or Strict baseline.",
    "scope": null,
    "baseline_version": null,
    "enforcement": "powershell_script",
    "tiers": [
      "Standard",
      "Strict"
    ],
    "cmdlets": [
      "New-HostedOutboundSpamFilterPolicy",
      "Set-HostedOutboundSpamFilterPolicy",
      "New-HostedOutboundSpamFilterRule",
      "Set-HostedOutboundSpamFilterRule",
      "Set-StrictMode"
    ],
    "sources": [
      "https://learn.microsoft.com/en-us/defender-office-365/recommended-settings-for-eop-and-office365"
    ],
    "source": {
      "path": "DEFENDER_O365/Policies/AntiSpamOutbound.ps1",
      "bytes": 5157,
      "sha256": "b3fa0653e3983743f58d48c4309d4ade28135c2bbc1027f7bb704f5a54e0c0fb"
    }
  },
  {
    "id": "mdo.exchange-online-policy.globalsettings",
    "product": "mdo",
    "platform": null,
    "category": "Exchange Online policy",
    "area": null,
    "name": "Global Settings",
    "description": "Applies the global (non-policy, tenant-wide) Microsoft Defender for Office 365 settings that Microsoft recommends: Safe Attachments for SharePoint/OneDrive/ Teams, Safe Documents, and Microsoft Teams protection (ZAP for Teams messages).",
    "scope": null,
    "baseline_version": null,
    "enforcement": "powershell_script",
    "tiers": null,
    "cmdlets": [
      "Set-AtpPolicyForO365",
      "New-TeamsProtectionPolicy",
      "Set-TeamsProtectionPolicy",
      "Set-StrictMode"
    ],
    "sources": [
      "https://learn.microsoft.com/en-us/defender-office-365/recommended-settings-for-eop-and-office365",
      "https://learn.microsoft.com/en-us/defender-office-365/safe-documents-in-e5-plus-security-about",
      "https://learn.microsoft.com/en-us/powershell/module/exchangepowershell/set-teamsprotectionpolicy",
      "https://learn.microsoft.com/en-us/defender-office-365/mdo-support-teams-about"
    ],
    "source": {
      "path": "DEFENDER_O365/Policies/GlobalSettings.ps1",
      "bytes": 6068,
      "sha256": "47c39184b240224e1b1986c0ab9095d2c7a5ae636cfa5ec28e23148d77e1eaa0"
    }
  },
  {
    "id": "mdo.exchange-online-policy.presetsecuritypolicies",
    "product": "mdo",
    "platform": null,
    "category": "Exchange Online policy",
    "area": null,
    "name": "Preset Security Policies",
    "description": "Assigns users/groups/domains to Microsoft's built-in Standard and/or Strict preset security policies in Exchange Online / Microsoft Defender for Office 365 (MDO).",
    "scope": null,
    "baseline_version": null,
    "enforcement": "powershell_script",
    "tiers": null,
    "cmdlets": [
      "Set-StrictMode",
      "Enable-PresetPolicy",
      "Set-EOPProtectionPolicyRule",
      "Enable-EOPProtectionPolicyRule",
      "Set-ATPProtectionPolicyRule",
      "Enable-ATPProtectionPolicyRule"
    ],
    "sources": [
      "https://learn.microsoft.com/en-us/defender-office-365/preset-security-policies"
    ],
    "source": {
      "path": "DEFENDER_O365/Policies/PresetSecurityPolicies.ps1",
      "bytes": 7146,
      "sha256": "1777739f991ba995a4ce3352f826e63cef440a5586844901801aceccf2ab623e"
    }
  },
  {
    "id": "mdo.exchange-online-policy.safeattachments",
    "product": "mdo",
    "platform": null,
    "category": "Exchange Online policy",
    "area": null,
    "name": "Safe Attachments",
    "description": "Idempotently creates/updates a custom Safe Attachments policy matching Microsoft's recommended Standard or Strict baseline (Microsoft Defender for Office 365 only).",
    "scope": null,
    "baseline_version": null,
    "enforcement": "powershell_script",
    "tiers": null,
    "cmdlets": [
      "New-SafeAttachmentPolicy",
      "Set-SafeAttachmentPolicy",
      "New-SafeAttachmentRule",
      "Set-SafeAttachmentRule",
      "Set-StrictMode"
    ],
    "sources": [
      "https://learn.microsoft.com/en-us/defender-office-365/recommended-settings-for-eop-and-office365"
    ],
    "source": {
      "path": "DEFENDER_O365/Policies/SafeAttachments.ps1",
      "bytes": 4206,
      "sha256": "ee45de30c0a7b11b29ed833099f9a31fc72dd16a09a8ec636a534b7991585eaa"
    }
  },
  {
    "id": "mdo.exchange-online-policy.safelinks",
    "product": "mdo",
    "platform": null,
    "category": "Exchange Online policy",
    "area": null,
    "name": "Safe Links",
    "description": "Idempotently creates/updates a custom Safe Links policy matching Microsoft's recommended Standard or Strict baseline (Microsoft Defender for Office 365 only).",
    "scope": null,
    "baseline_version": null,
    "enforcement": "powershell_script",
    "tiers": null,
    "cmdlets": [
      "New-SafeLinksPolicy",
      "Set-SafeLinksPolicy",
      "New-SafeLinksRule",
      "Set-SafeLinksRule",
      "Set-StrictMode"
    ],
    "sources": [
      "https://learn.microsoft.com/en-us/defender-office-365/recommended-settings-for-eop-and-office365"
    ],
    "source": {
      "path": "DEFENDER_O365/Policies/SafeLinks.ps1",
      "bytes": 4664,
      "sha256": "d841296ddedb0f65d419b6b20eb30c6469f4ead1fb7594f91902b8a7a6a03707"
    }
  },
  {
    "id": "purview.audit.enable-unifiedauditlog",
    "product": "purview",
    "platform": null,
    "category": "Audit",
    "area": null,
    "name": "Enable Unified Audit Log",
    "description": "Verifies/enables the Microsoft Purview (Microsoft 365) unified audit log for the tenant.",
    "scope": null,
    "baseline_version": null,
    "enforcement": "powershell_script",
    "tiers": null,
    "cmdlets": [
      "Set-AdminAuditLogConfig",
      "Enable-UnifiedAuditLog"
    ],
    "sources": [
      "https://learn.microsoft.com/en-us/purview/audit-log-enable-disable"
    ],
    "source": {
      "path": "PURVIEW/Audit/01-Enable-UnifiedAuditLog.ps1",
      "bytes": 2246,
      "sha256": "4f330cba1f3219d867335bde6120fd9794ccf5b2a1bee9791dc6898b16a4eb49"
    }
  },
  {
    "id": "purview.audit.new-auditretentionpolicies",
    "product": "purview",
    "platform": null,
    "category": "Audit",
    "area": null,
    "name": "New Audit Retention Policies",
    "description": "Creates supplemental Microsoft Purview Audit (Premium) log retention policies for record types/scenarios not fully covered by the tenant's built-in default retention policy.",
    "scope": null,
    "baseline_version": null,
    "enforcement": "powershell_script",
    "tiers": null,
    "cmdlets": [
      "New-UnifiedAuditLogRetentionPolicy",
      "New-AuditRetentionPolicies"
    ],
    "sources": [
      "https://learn.microsoft.com/en-us/purview/audit-log-retention-policies"
    ],
    "source": {
      "path": "PURVIEW/Audit/02-New-AuditRetentionPolicies.ps1",
      "bytes": 5754,
      "sha256": "38218c15084f5beb746db33f1e5aa03f8335525fcc37b41d2790f273284c633f"
    }
  },
  {
    "id": "purview.dlp.new-dlppolicy-endpoint-devices",
    "product": "purview",
    "platform": null,
    "category": "DLP",
    "area": null,
    "name": "New Dlp Policy Endpoint Devices",
    "description": "Recreates Microsoft's \"Default policy for devices\" (Endpoint DLP) using New-DlpCompliancePolicy / New-DlpComplianceRule.",
    "scope": null,
    "baseline_version": null,
    "enforcement": "powershell_script",
    "tiers": null,
    "cmdlets": [
      "New-DlpCompliancePolicy",
      "New-DlpComplianceRule",
      "New-DlpPolicy"
    ],
    "sources": [
      "https://learn.microsoft.com/en-us/purview/endpoint-dlp-default-device-policy",
      "https://learn.microsoft.com/en-us/purview/sit-defn-credit-card-number"
    ],
    "source": {
      "path": "PURVIEW/DLP/02-New-DlpPolicy-Endpoint-Devices.ps1",
      "bytes": 4651,
      "sha256": "bcf05accfc4482aa5c83421a3d2ecc8adeaff56bf0feed2ad959bf4113ab7498"
    }
  },
  {
    "id": "purview.dlp.new-dlppolicy-financialdata",
    "product": "purview",
    "platform": null,
    "category": "DLP",
    "area": null,
    "name": "New Dlp Policy Financial Data",
    "description": "Creates a baseline \"Financial Data\" DLP policy covering Exchange, SharePoint, OneDrive, and Teams, modeled on Microsoft's \"Financial\" category of built-in DLP policy templates.",
    "scope": null,
    "baseline_version": null,
    "enforcement": "powershell_script",
    "tiers": null,
    "cmdlets": [
      "New-DlpPolicy",
      "New-DlpCompliancePolicy",
      "New-DlpComplianceRule"
    ],
    "sources": [
      "https://learn.microsoft.com/en-us/purview/dlp-policy-reference",
      "https://learn.microsoft.com/en-us/purview/sit-defn-credit-card-number",
      "https://learn.microsoft.com/en-us/purview/sit-defn-us-bank-account-number",
      "https://learn.microsoft.com/en-us/purview/sit-defn-swift-code"
    ],
    "source": {
      "path": "PURVIEW/DLP/04-New-DlpPolicy-FinancialData.ps1",
      "bytes": 4464,
      "sha256": "91755575c0704e116edd084a5ce378cce0aa16677d5e2a8e15fe583fd033fe80"
    }
  },
  {
    "id": "purview.dlp.new-dlppolicy-office365-baseline",
    "product": "purview",
    "platform": null,
    "category": "DLP",
    "area": null,
    "name": "New Dlp Policy Office365 Baseline",
    "description": "Recreates Microsoft's \"Default Office 365 DLP policy\" using New-DlpCompliancePolicy / New-DlpComplianceRule.",
    "scope": null,
    "baseline_version": null,
    "enforcement": "powershell_script",
    "tiers": null,
    "cmdlets": [
      "New-DlpCompliancePolicy",
      "New-DlpComplianceRule",
      "New-DlpPolicy"
    ],
    "sources": [
      "https://learn.microsoft.com/en-us/purview/dlp-o365-default-policy",
      "https://learn.microsoft.com/en-us/purview/sit-defn-credit-card-number",
      "https://learn.microsoft.com/en-us/powershell/module/exchangepowershell/new-dlpcompliancepolicy",
      "https://learn.microsoft.com/en-us/powershell/module/exchangepowershell/new-dlpcompliancerule"
    ],
    "source": {
      "path": "PURVIEW/DLP/01-New-DlpPolicy-Office365-Baseline.ps1",
      "bytes": 4202,
      "sha256": "769f2fb21a0decf5934507d1b739b8241db844df0dc95a86b5f271de481a6d7f"
    }
  },
  {
    "id": "purview.dlp.new-dlppolicy-pii-us",
    "product": "purview",
    "platform": null,
    "category": "DLP",
    "area": null,
    "name": "New Dlp Policy PII US",
    "description": "Creates a baseline \"US PII Data\" DLP policy covering Exchange, SharePoint, OneDrive, and Teams, modeled on Microsoft's built-in \"U.S. Personally Identifiable Information (PII) Data\" policy template.",
    "scope": null,
    "baseline_version": null,
    "enforcement": "powershell_script",
    "tiers": null,
    "cmdlets": [
      "New-DlpCompliancePolicy",
      "New-DlpComplianceRule",
      "New-DlpPolicy"
    ],
    "sources": [
      "https://learn.microsoft.com/en-us/purview/dlp-policy-reference",
      "https://learn.microsoft.com/en-us/purview/sit-defn-us-social-security-number-ssn",
      "https://learn.microsoft.com/en-us/purview/insider-risk-management-policy-templates",
      "https://learn.microsoft.com/en-us/purview/sit-sensitive-information-type-entity-definitions"
    ],
    "source": {
      "path": "PURVIEW/DLP/03-New-DlpPolicy-PII-US.ps1",
      "bytes": 6390,
      "sha256": "ebf3f8978482fcb595cde5a48d385b37a07ac0592c9cd6320dbedb37e96b2fcb"
    }
  },
  {
    "id": "purview.retention.new-retentionlabels",
    "product": "purview",
    "platform": null,
    "category": "Retention",
    "area": null,
    "name": "New Retention Labels",
    "description": "Creates a baseline set of retention labels (New-ComplianceTag) covering common regulatory and business-driven retention scenarios that Microsoft documents as worked examples.",
    "scope": null,
    "baseline_version": null,
    "enforcement": "powershell_script",
    "tiers": null,
    "cmdlets": [
      "New-ComplianceTag",
      "New-RetentionPolicies",
      "New-RetentionLabels"
    ],
    "sources": [
      "https://learn.microsoft.com/en-us/purview/retention",
      "https://learn.microsoft.com/en-us/powershell/module/exchangepowershell/new-compliancetag"
    ],
    "source": {
      "path": "PURVIEW/Retention/01-New-RetentionLabels.ps1",
      "bytes": 5924,
      "sha256": "41ca600ca951a9be9f78444da5d4b2b390e5924dd1bcbb9925808543378d51ea"
    }
  },
  {
    "id": "purview.retention.new-retentionpolicies",
    "product": "purview",
    "platform": null,
    "category": "Retention",
    "area": null,
    "name": "New Retention Policies",
    "description": "Publishes the retention labels from 01-New-RetentionLabels.ps1 and creates org-wide auto-apply retention POLICIES (as distinct from labels) for Exchange, SharePoint, OneDrive, and Microsoft 365 Groups.",
    "scope": null,
    "baseline_version": null,
    "enforcement": "powershell_script",
    "tiers": null,
    "cmdlets": [
      "New-RetentionLabels",
      "New-RetentionPolicies",
      "New-RetentionCompliancePolicy",
      "New-RetentionComplianceRule"
    ],
    "sources": [
      "https://learn.microsoft.com/en-us/purview/retention",
      "https://learn.microsoft.com/en-us/powershell/module/exchangepowershell/new-retentioncompliancepolicy",
      "https://learn.microsoft.com/en-us/powershell/module/exchangepowershell/new-retentioncompliancerule"
    ],
    "source": {
      "path": "PURVIEW/Retention/02-New-RetentionPolicies.ps1",
      "bytes": 5427,
      "sha256": "1023ce41c80eb9a79a9a41c53ae78755914bed6fe1602ff805e01bc15bf18552"
    }
  },
  {
    "id": "purview.sensitivitylabels.new-labelpolicy",
    "product": "purview",
    "platform": null,
    "category": "SensitivityLabels",
    "area": null,
    "name": "New Label Policy",
    "description": "Publishes the labels created by 01-New-SensitivityLabels.ps1 with the Microsoft-documented default label policy settings, using `New-LabelPolicy`.",
    "scope": null,
    "baseline_version": null,
    "enforcement": "powershell_script",
    "tiers": null,
    "cmdlets": [
      "New-SensitivityLabels",
      "New-LabelPolicy",
      "Set-LabelPolicy"
    ],
    "sources": [
      "https://learn.microsoft.com/en-us/purview/default-sensitivity-labels-policies",
      "https://learn.microsoft.com/en-us/powershell/module/exchangepowershell/new-labelpolicy"
    ],
    "source": {
      "path": "PURVIEW/SensitivityLabels/02-New-LabelPolicy.ps1",
      "bytes": 4463,
      "sha256": "e14bfa2b8b23dd470477da55962f414e43191a7db06f592896691234003e04eb"
    }
  },
  {
    "id": "purview.sensitivitylabels.new-sensitivitylabels",
    "product": "purview",
    "platform": null,
    "category": "SensitivityLabels",
    "area": null,
    "name": "New Sensitivity Labels",
    "description": "Creates the Microsoft-documented default sensitivity label taxonomy using the ExchangePowerShell / Security & Compliance PowerShell `New-Label` cmdlet.",
    "scope": null,
    "baseline_version": null,
    "enforcement": "powershell_script",
    "tiers": null,
    "cmdlets": [
      "New-Label",
      "Set-Label",
      "New-SensitivityLabels",
      "New-LabelPolicy"
    ],
    "sources": [
      "https://learn.microsoft.com/en-us/purview/default-sensitivity-labels-policies",
      "https://learn.microsoft.com/en-us/powershell/module/exchangepowershell/new-label"
    ],
    "source": {
      "path": "PURVIEW/SensitivityLabels/01-New-SensitivityLabels.ps1",
      "bytes": 13384,
      "sha256": "13ee676154c6f592df1f78d44e8d5fb1a3501c3ddf3e45c1cb98245c2cf06297"
    }
  }
];
