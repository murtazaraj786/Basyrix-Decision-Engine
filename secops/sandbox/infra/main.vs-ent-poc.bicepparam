using './main.bicep'

param prefix = 'capepoc001'
param location = 'uksouth'
param deploymentMode = 'poc'
param existingFirewallPrivateIp = ''
param existingLogAnalyticsWorkspaceResourceId = ''
param deployBastion = false
param deployLogAnalytics = false
param deploySentinel = false

param deployCape = true
param capeHostVmSize = 'Standard_D2s_v3'
param capeHostImageId = ''
param capeHostAdminUsername = 'capeadmin'
param capeHostSshPublicKey = 'TODO-SSH-PUBLIC-KEY'
param capeHostApiPrivateIp = '10.80.20.4'
param capeHostGuestPrivateIp = '10.80.10.10'
param capeApiPort = 8000

param capeWorkerDeploymentModel = 'single'
param capeWorkerVmssInstanceCount = 1
param capeWorkerVmSize = 'Standard_D2s_v3'
param capeWorkerPrivateIp = '10.80.10.4'
param capeWorkerAutoscaleEnabled = false
param capeWorkerAutoscaleDefault = 1
param capeWorkerAutoscaleMin = 1
param capeWorkerAutoscaleMax = 1
param capeWorkerScaleOutCpuPercent = 70
param capeWorkerScaleInCpuPercent = 30
param capeWorkerImageId = ''
param capeWorkerAdminUsername = 'capeworker'
param capeWorkerAdminPassword = ''
param capeMachinerySpObjectId = ''

param vnetAddressSpace = '10.80.0.0/16'
param detonationSubnetPrefix = '10.80.10.0/24'
param investigationSubnetPrefix = '10.80.20.0/24'
param firewallSubnetPrefix = '10.80.0.0/24'
param bastionSubnetPrefix = '10.80.1.0/26'
param logRetentionInDays = 90
