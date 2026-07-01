targetScope = 'resourceGroup'

@description('Deployment location')
param location string = resourceGroup().location

@description('Environment prefix for resource naming')
param prefix string

@description('Deployment mode: greenfield creates full stack, integration reuses existing shared services')
@allowed([
  'greenfield'
  'integration'
  'poc'
])
param deploymentMode string = 'integration'

@description('Virtual network CIDR range')
param vnetAddressSpace string = '10.80.0.0/16'

@description('Detonation subnet CIDR')
param detonationSubnetPrefix string = '10.80.10.0/24'

@description('Investigation subnet CIDR')
param investigationSubnetPrefix string = '10.80.20.0/24'

@description('Azure Firewall subnet CIDR')
param firewallSubnetPrefix string = '10.80.0.0/24'

@description('Azure Bastion subnet CIDR')
param bastionSubnetPrefix string = '10.80.1.0/26'

@description('Log retention in days')
param logRetentionInDays int = 90

@description('Existing firewall private IP for route next hop when deploymentMode=integration')
param existingFirewallPrivateIp string = ''

@description('Existing Log Analytics workspace resource ID when deployLogAnalytics=false')
param existingLogAnalyticsWorkspaceResourceId string = ''

@description('Deploy local Bastion in this resource group')
param deployBastion bool = false

@description('Deploy Log Analytics workspace in this resource group')
param deployLogAnalytics bool = false

@description('Deploy Sentinel solution in this resource group (requires local Log Analytics workspace)')
param deploySentinel bool = false

@description('Deploy CAPE Azure infrastructure in PoC mode (host VM + worker VMSS)')
param deployCape bool = false

@description('CAPE host VM size')
param capeHostVmSize string = 'Standard_D2s_v3'

@description('Optional Shared Image Gallery image id for CAPE host VM (Linux). If empty, marketplace Ubuntu image is used.')
param capeHostImageId string = ''

@description('CAPE host admin username')
param capeHostAdminUsername string = 'capeadmin'

@description('SSH public key for CAPE host VM')
param capeHostSshPublicKey string = ''

@description('Static private IP for CAPE host API NIC in investigation subnet')
param capeHostApiPrivateIp string = '10.80.20.4'

@description('Static private IP for CAPE host guest-facing NIC in detonation subnet')
param capeHostGuestPrivateIp string = '10.80.10.10'

@description('CAPE API port on host VM')
param capeApiPort int = 8000

@description('CAPE worker VMSS instance count')
param capeWorkerVmssInstanceCount int = 1

@description('CAPE worker VMSS size')
param capeWorkerVmSize string = 'Standard_D2s_v3'

@description('Static private IP for single CAPE worker VM in detonation subnet')
param capeWorkerPrivateIp string = '10.80.10.4'

@description('CAPE worker deployment model')
@allowed([
  'single'
  'vmss'
])
param capeWorkerDeploymentModel string = 'single'

@description('Enable autoscale profile for CAPE worker VMSS')
param capeWorkerAutoscaleEnabled bool = false

@description('Default CAPE worker VMSS instance count when autoscale is enabled')
param capeWorkerAutoscaleDefault int = 1

@description('Minimum CAPE worker VMSS instance count when autoscale is enabled')
param capeWorkerAutoscaleMin int = 1

@description('Maximum CAPE worker VMSS instance count when autoscale is enabled')
param capeWorkerAutoscaleMax int = 1

@description('Scale out threshold for average CPU percentage')
param capeWorkerScaleOutCpuPercent int = 70

@description('Scale in threshold for average CPU percentage')
param capeWorkerScaleInCpuPercent int = 30

@description('Shared image resource ID or marketplace URN for CAPE worker Windows image')
param capeWorkerImageId string = ''

@description('CAPE worker VMSS local admin username')
param capeWorkerAdminUsername string = 'capeworker'

@secure()
@description('CAPE worker VMSS local admin password')
param capeWorkerAdminPassword string = ''

@description('Object ID of CAPE Azure machinery service principal for optional role assignment')
param capeMachinerySpObjectId string = ''

var vnetName = '${prefix}-vnet'
var laName = '${prefix}-law'
var evidenceStorageName = toLower(replace('${prefix}evidence', '-', ''))
var kvName = '${prefix}-kv'
var firewallPipName = '${prefix}-fw-pip'
var firewallName = '${prefix}-fw'
var bastionPipName = '${prefix}-bas-pip'
var bastionName = '${prefix}-bastion'
var useGreenfield = deploymentMode == 'greenfield'
var usePoc = deploymentMode == 'poc'
var deployCapeInPoc = deployCape && usePoc
var capeHostImageReference = empty(capeHostImageId)
  ? {
      publisher: 'Canonical'
      offer: '0001-com-ubuntu-server-jammy'
      sku: '22_04-lts-gen2'
      version: 'latest'
    }
  : {
      id: capeHostImageId
    }
var effectiveDeployBastion = deployBastion || useGreenfield
var effectiveDeployLogAnalytics = deployLogAnalytics || useGreenfield
var effectiveDeploySentinel = (deploySentinel || useGreenfield) && effectiveDeployLogAnalytics
var firewallRouteNextHopIp = usePoc ? '' : (useGreenfield ? '10.80.0.4' : existingFirewallPrivateIp)
var deployCapeWorker = deployCapeInPoc && !empty(capeWorkerImageId)
var deployCapeWorkerSingle = deployCapeWorker && capeWorkerDeploymentModel == 'single'
var deployCapeWorkerVmss = deployCapeWorker && capeWorkerDeploymentModel == 'vmss'
var capeWorkerImageReference = startsWith(capeWorkerImageId, '/subscriptions/')
  ? {
      id: capeWorkerImageId
    }
  : contains(capeWorkerImageId, ':')
    ? {
        publisher: split(capeWorkerImageId, ':')[0]
        offer: split(capeWorkerImageId, ':')[1]
        sku: split(capeWorkerImageId, ':')[2]
        version: split(capeWorkerImageId, ':')[3]
      }
    : {
        publisher: 'MicrosoftWindowsDesktop'
        offer: 'Windows-10'
        sku: 'win10-22h2-pro-g2'
        version: 'latest'
      }
var vnetSubnets = concat(
  useGreenfield ? [
    {
      name: 'AzureFirewallSubnet'
      properties: {
        addressPrefix: firewallSubnetPrefix
      }
    }
  ] : [],
  [
    {
      name: 'detonation-snet'
      properties: {
        addressPrefix: detonationSubnetPrefix
        networkSecurityGroup: {
          id: nsgDetonation.id
        }
      }
    }
    {
      name: 'investigation-snet'
      properties: {
        addressPrefix: investigationSubnetPrefix
        networkSecurityGroup: {
          id: nsgInvestigation.id
        }
      }
    }
  ],
  effectiveDeployBastion ? [
    {
      name: 'AzureBastionSubnet'
      properties: {
        addressPrefix: bastionSubnetPrefix
      }
    }
  ] : []
)

resource nsgDetonation 'Microsoft.Network/networkSecurityGroups@2023-11-01' = {
  name: '${prefix}-detonation-nsg'
  location: location
  properties: {
    securityRules: [
      {
        name: 'DenyInternetInbound'
        properties: {
          protocol: '*'
          sourcePortRange: '*'
          destinationPortRange: '*'
          sourceAddressPrefix: 'Internet'
          destinationAddressPrefix: '*'
          access: 'Deny'
          priority: 100
          direction: 'Inbound'
        }
      }
      {
        name: 'AllowVnetInbound'
        properties: {
          protocol: '*'
          sourcePortRange: '*'
          destinationPortRange: '*'
          sourceAddressPrefix: 'VirtualNetwork'
          destinationAddressPrefix: '*'
          access: 'Allow'
          priority: 200
          direction: 'Inbound'
        }
      }
    ]
  }
}

resource nsgInvestigation 'Microsoft.Network/networkSecurityGroups@2023-11-01' = {
  name: '${prefix}-investigation-nsg'
  location: location
  properties: {
    securityRules: concat([
      {
        name: 'AllowBastionRdpSsh'
        properties: {
          protocol: 'Tcp'
          sourcePortRange: '*'
          destinationPortRanges: [
            '22'
            '3389'
          ]
          sourceAddressPrefix: 'VirtualNetwork'
          destinationAddressPrefix: '*'
          access: 'Allow'
          priority: 100
          direction: 'Inbound'
        }
      }
    ], deployCapeInPoc ? [
      {
        name: 'AllowCapeApiFromVnet'
        properties: {
          protocol: 'Tcp'
          sourcePortRange: '*'
          destinationPortRange: string(capeApiPort)
          sourceAddressPrefix: 'VirtualNetwork'
          destinationAddressPrefix: '*'
          access: 'Allow'
          priority: 110
          direction: 'Inbound'
        }
      }
    ] : [], [
      {
        name: 'DenyInternetInbound'
        properties: {
          protocol: '*'
          sourcePortRange: '*'
          destinationPortRange: '*'
          sourceAddressPrefix: 'Internet'
          destinationAddressPrefix: '*'
          access: 'Deny'
          priority: 200
          direction: 'Inbound'
        }
      }
    ])
  }
}

resource vnet 'Microsoft.Network/virtualNetworks@2023-11-01' = {
  name: vnetName
  location: location
  properties: {
    addressSpace: {
      addressPrefixes: [
        vnetAddressSpace
      ]
    }
    subnets: vnetSubnets
  }
}

resource capeHostApiNic 'Microsoft.Network/networkInterfaces@2023-11-01' = if (deployCapeInPoc) {
  name: '${prefix}-cape-host-api-nic'
  location: location
  properties: {
    ipConfigurations: [
      {
        name: 'ipconfig1'
        properties: {
          privateIPAllocationMethod: 'Static'
          privateIPAddress: capeHostApiPrivateIp
          subnet: {
            id: '${vnet.id}/subnets/investigation-snet'
          }
        }
      }
    ]
  }
}

resource capeHostGuestNic 'Microsoft.Network/networkInterfaces@2023-11-01' = if (deployCapeInPoc) {
  name: '${prefix}-cape-host-guest-nic'
  location: location
  properties: {
    enableIPForwarding: true
    ipConfigurations: [
      {
        name: 'ipconfig1'
        properties: {
          privateIPAllocationMethod: 'Static'
          privateIPAddress: capeHostGuestPrivateIp
          subnet: {
            id: '${vnet.id}/subnets/detonation-snet'
          }
        }
      }
    ]
  }
}

resource capeHostVm 'Microsoft.Compute/virtualMachines@2023-09-01' = if (deployCapeInPoc) {
  name: '${prefix}-cape-host'
  location: location
  properties: {
    hardwareProfile: {
      vmSize: capeHostVmSize
    }
    storageProfile: {
      imageReference: capeHostImageReference
      osDisk: {
        createOption: 'FromImage'
        managedDisk: {
          storageAccountType: 'Premium_LRS'
        }
      }
    }
    osProfile: {
      computerName: 'cape-host'
      adminUsername: capeHostAdminUsername
      customData: loadFileAsBase64('./cape/templates/cloud-init/cape-host-cloud-init.sh')
      linuxConfiguration: {
        disablePasswordAuthentication: true
        ssh: {
          publicKeys: [
            {
              path: '/home/${capeHostAdminUsername}/.ssh/authorized_keys'
              keyData: capeHostSshPublicKey
            }
          ]
        }
      }
    }
    networkProfile: {
      networkInterfaces: [
        {
          id: capeHostApiNic.id
          properties: {
            primary: true
          }
        }
        {
          id: capeHostGuestNic.id
          properties: {
            primary: false
          }
        }
      ]
    }
  }
}

resource capeGuestRouteTable 'Microsoft.Network/routeTables@2023-11-01' = if (deployCapeInPoc) {
  name: '${prefix}-cape-guest-rt'
  location: location
  properties: {
    routes: [
      {
        name: 'DefaultViaCapeHost'
        properties: {
          addressPrefix: '0.0.0.0/0'
          nextHopType: 'VirtualAppliance'
          nextHopIpAddress: capeHostGuestPrivateIp
        }
      }
    ]
  }
}

resource detonationSubnetCapeRoute 'Microsoft.Network/virtualNetworks/subnets@2023-11-01' = if (deployCapeInPoc) {
  parent: vnet
  name: 'detonation-snet'
  properties: {
    addressPrefix: detonationSubnetPrefix
    networkSecurityGroup: {
      id: nsgDetonation.id
    }
    routeTable: {
      id: capeGuestRouteTable.id
    }
  }
}

resource capeWorkerNic 'Microsoft.Network/networkInterfaces@2023-11-01' = if (deployCapeWorkerSingle) {
  name: '${prefix}-cape-worker-nic'
  location: location
  properties: {
    ipConfigurations: [
      {
        name: 'ipconfig1'
        properties: {
          privateIPAllocationMethod: 'Static'
          privateIPAddress: capeWorkerPrivateIp
          subnet: {
            id: '${vnet.id}/subnets/detonation-snet'
          }
        }
      }
    ]
  }
}

resource capeWorkerVm 'Microsoft.Compute/virtualMachines@2023-09-01' = if (deployCapeWorkerSingle) {
  name: '${prefix}-cape-worker-01'
  location: location
  properties: {
    hardwareProfile: {
      vmSize: capeWorkerVmSize
    }
    storageProfile: {
      imageReference: capeWorkerImageReference
      osDisk: {
        createOption: 'FromImage'
        caching: 'ReadWrite'
        managedDisk: {
          storageAccountType: 'Premium_LRS'
        }
      }
    }
    osProfile: {
      computerName: 'cape-worker-01'
      adminUsername: capeWorkerAdminUsername
      adminPassword: capeWorkerAdminPassword
      windowsConfiguration: {
        provisionVMAgent: true
      }
    }
    networkProfile: {
      networkInterfaces: [
        {
          id: capeWorkerNic.id
          properties: {
            primary: true
          }
        }
      ]
    }
  }
}

resource capeWorkerVmss 'Microsoft.Compute/virtualMachineScaleSets@2023-09-01' = if (deployCapeWorkerVmss) {
  name: '${prefix}-cape-workers'
  location: location
  sku: {
    name: capeWorkerVmSize
    tier: 'Standard'
    capacity: capeWorkerVmssInstanceCount
  }
  properties: {
    overprovision: false
    upgradePolicy: {
      mode: 'Manual'
    }
    virtualMachineProfile: {
      storageProfile: {
        imageReference: capeWorkerImageReference
        osDisk: {
          createOption: 'FromImage'
          caching: 'ReadWrite'
          managedDisk: {
            storageAccountType: 'Premium_LRS'
          }
        }
      }
      osProfile: {
        computerNamePrefix: 'capew'
        adminUsername: capeWorkerAdminUsername
        adminPassword: capeWorkerAdminPassword
        windowsConfiguration: {
          provisionVMAgent: true
        }
      }
      networkProfile: {
        networkInterfaceConfigurations: [
          {
            name: 'cape-worker-nic'
            properties: {
              primary: true
              ipConfigurations: [
                {
                  name: 'ipconfig1'
                  properties: {
                    subnet: {
                      id: '${vnet.id}/subnets/detonation-snet'
                    }
                  }
                }
              ]
            }
          }
        ]
      }
    }
  }
}

resource capeWorkerAutoscale 'Microsoft.Insights/autoscaleSettings@2022-10-01' = if (deployCapeWorkerVmss && capeWorkerAutoscaleEnabled) {
  name: '${prefix}-cape-workers-autoscale'
  location: location
  properties: {
    enabled: true
    targetResourceUri: capeWorkerVmss.id
    profiles: [
      {
        name: 'cpu-based'
        capacity: {
          minimum: string(capeWorkerAutoscaleMin)
          maximum: string(capeWorkerAutoscaleMax)
          default: string(capeWorkerAutoscaleDefault)
        }
        rules: [
          {
            metricTrigger: {
              metricName: 'Percentage CPU'
              metricResourceUri: capeWorkerVmss.id
              timeGrain: 'PT1M'
              statistic: 'Average'
              timeWindow: 'PT5M'
              timeAggregation: 'Average'
              operator: 'GreaterThan'
              threshold: capeWorkerScaleOutCpuPercent
            }
            scaleAction: {
              direction: 'Increase'
              type: 'ChangeCount'
              value: '1'
              cooldown: 'PT5M'
            }
          }
          {
            metricTrigger: {
              metricName: 'Percentage CPU'
              metricResourceUri: capeWorkerVmss.id
              timeGrain: 'PT1M'
              statistic: 'Average'
              timeWindow: 'PT10M'
              timeAggregation: 'Average'
              operator: 'LessThan'
              threshold: capeWorkerScaleInCpuPercent
            }
            scaleAction: {
              direction: 'Decrease'
              type: 'ChangeCount'
              value: '1'
              cooldown: 'PT10M'
            }
          }
        ]
      }
    ]
  }
}

resource capeMachineryContributor 'Microsoft.Authorization/roleAssignments@2022-04-01' = if (deployCapeInPoc && !empty(capeMachinerySpObjectId)) {
  name: guid(resourceGroup().id, capeMachinerySpObjectId, 'cape-machinery-contributor')
  properties: {
    principalId: capeMachinerySpObjectId
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', 'b24988ac-6180-42a0-ab88-20f7382dd24c')
  }
}

resource capeMachineryVnetReader 'Microsoft.Authorization/roleAssignments@2022-04-01' = if (deployCapeInPoc && !empty(capeMachinerySpObjectId)) {
  name: guid(vnet.id, capeMachinerySpObjectId, 'cape-machinery-vnet-reader')
  scope: vnet
  properties: {
    principalId: capeMachinerySpObjectId
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', 'acdd72a7-3385-48ef-bd42-f606fba81ae7')
  }
}

resource firewallPip 'Microsoft.Network/publicIPAddresses@2023-11-01' = if (useGreenfield) {
  name: firewallPipName
  location: location
  sku: {
    name: 'Standard'
  }
  properties: {
    publicIPAllocationMethod: 'Static'
  }
}

resource firewallPolicy 'Microsoft.Network/firewallPolicies@2023-11-01' = if (useGreenfield) {
  name: '${prefix}-fw-policy'
  location: location
  properties: {
    threatIntelMode: 'Alert'
  }
}

resource firewall 'Microsoft.Network/azureFirewalls@2023-11-01' = if (useGreenfield) {
  name: firewallName
  location: location
  properties: {
    sku: {
      name: 'AZFW_VNet'
      tier: 'Standard'
    }
    firewallPolicy: {
      id: firewallPolicy.id
    }
    ipConfigurations: [
      {
        name: 'azureFirewallIpConfig'
        properties: {
          publicIPAddress: {
            id: firewallPip.id
          }
          subnet: {
            id: '${vnet.id}/subnets/AzureFirewallSubnet'
          }
        }
      }
    ]
  }
}

resource routeTable 'Microsoft.Network/routeTables@2023-11-01' = if (!usePoc) {
  name: '${prefix}-sandbox-rt'
  location: location
  properties: {
    routes: [
      {
        name: 'DefaultToFirewall'
        properties: {
          addressPrefix: '0.0.0.0/0'
          nextHopType: 'VirtualAppliance'
          nextHopIpAddress: firewallRouteNextHopIp
        }
      }
    ]
  }
}

resource detonationSubnetRoute 'Microsoft.Network/virtualNetworks/subnets@2023-11-01' = if (!usePoc) {
  parent: vnet
  name: 'detonation-snet'
  properties: {
    addressPrefix: detonationSubnetPrefix
    networkSecurityGroup: {
      id: nsgDetonation.id
    }
    routeTable: {
      id: routeTable.id
    }
  }
}

resource investigationSubnetRoute 'Microsoft.Network/virtualNetworks/subnets@2023-11-01' = if (!usePoc) {
  parent: vnet
  name: 'investigation-snet'
  properties: {
    addressPrefix: investigationSubnetPrefix
    networkSecurityGroup: {
      id: nsgInvestigation.id
    }
    routeTable: {
      id: routeTable.id
    }
  }
}

resource bastionPip 'Microsoft.Network/publicIPAddresses@2023-11-01' = if (effectiveDeployBastion) {
  name: bastionPipName
  location: location
  sku: {
    name: 'Standard'
  }
  properties: {
    publicIPAllocationMethod: 'Static'
  }
}

resource bastion 'Microsoft.Network/bastionHosts@2023-11-01' = if (effectiveDeployBastion) {
  name: bastionName
  location: location
  properties: {
    ipConfigurations: [
      {
        name: 'bastion-ipconfig'
        properties: {
          subnet: {
            id: '${vnet.id}/subnets/AzureBastionSubnet'
          }
          publicIPAddress: {
            id: bastionPip.id
          }
        }
      }
    ]
  }
}

resource logAnalytics 'Microsoft.OperationalInsights/workspaces@2023-09-01' = if (effectiveDeployLogAnalytics) {
  name: laName
  location: location
  properties: {
    retentionInDays: logRetentionInDays
    features: {
      enableLogAccessUsingOnlyResourcePermissions: true
    }
    sku: {
      name: 'PerGB2018'
    }
  }
}

resource sentinelSolution 'Microsoft.OperationsManagement/solutions@2015-11-01-preview' = if (effectiveDeploySentinel) {
  name: 'SecurityInsights(${logAnalytics.name})'
  location: location
  plan: {
    name: 'SecurityInsights(${logAnalytics.name})'
    publisher: 'Microsoft'
    product: 'OMSGallery/SecurityInsights'
  }
  properties: {
    workspaceResourceId: logAnalytics.id
  }
}

resource evidenceStorage 'Microsoft.Storage/storageAccounts@2023-05-01' = {
  name: evidenceStorageName
  location: location
  sku: {
    name: 'Standard_LRS'
  }
  kind: 'StorageV2'
  properties: {
    allowBlobPublicAccess: false
    supportsHttpsTrafficOnly: true
    minimumTlsVersion: 'TLS1_2'
  }
}

resource evidenceContainer 'Microsoft.Storage/storageAccounts/blobServices/containers@2023-05-01' = {
  name: '${evidenceStorage.name}/default/evidence'
  properties: {
    publicAccess: 'None'
  }
}

resource keyVault 'Microsoft.KeyVault/vaults@2023-07-01' = {
  name: kvName
  location: location
  properties: {
    enableRbacAuthorization: true
    tenantId: subscription().tenantId
    sku: {
      family: 'A'
      name: 'standard'
    }
    enabledForDeployment: false
    enabledForDiskEncryption: false
    enabledForTemplateDeployment: false
    publicNetworkAccess: 'Enabled'
  }
}

resource privateDns 'Microsoft.Network/privateDnsZones@2020-06-01' = {
  name: 'privatelink.blob.${environment().suffixes.storage}'
  location: 'global'
}

resource privateDnsLink 'Microsoft.Network/privateDnsZones/virtualNetworkLinks@2020-06-01' = {
  parent: privateDns
  name: '${prefix}-dns-link'
  location: 'global'
  properties: {
    virtualNetwork: {
      id: vnet.id
    }
    registrationEnabled: false
  }
}

output logAnalyticsWorkspaceId string = effectiveDeployLogAnalytics ? logAnalytics.id : existingLogAnalyticsWorkspaceResourceId
output evidenceStorageAccount string = evidenceStorage.name
output keyVaultName string = keyVault.name
output deploymentModeSelected string = deploymentMode
output effectiveFirewallRouteNextHopIp string = firewallRouteNextHopIp
output bastionDeployed bool = effectiveDeployBastion
output logAnalyticsDeployed bool = effectiveDeployLogAnalytics
output sentinelDeployed bool = effectiveDeploySentinel
output capeDeployed bool = deployCapeInPoc
output capeHostApiPrivateIpOut string = deployCapeInPoc ? capeHostApiPrivateIp : ''
output capeHostGuestPrivateIpOut string = deployCapeInPoc ? capeHostGuestPrivateIp : ''
output capeWorkerPrivateIpOut string = deployCapeWorkerSingle ? capeWorkerPrivateIp : ''
output capeWorkerDeploymentModelOut string = deployCapeWorker ? capeWorkerDeploymentModel : ''
output capeWorkerVmName string = deployCapeWorkerSingle ? capeWorkerVm.name : ''
output capeWorkerVmssName string = deployCapeWorkerVmss ? capeWorkerVmss.name : ''
output capeWorkerAutoscaleEnabledOut bool = deployCapeWorkerVmss && capeWorkerAutoscaleEnabled
