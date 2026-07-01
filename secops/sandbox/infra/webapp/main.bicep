targetScope = 'resourceGroup'

@description('Deployment location')
param location string = resourceGroup().location

@description('Resource name prefix')
param prefix string

@description('SKU for App Service Plan')
param appServiceSku string = 'B1'

@description('Tier for App Service Plan SKU')
param appServiceTier string = 'Basic'

@description('Node runtime for Linux web app')
param linuxFxVersion string = 'NODE|24-lts'

@description('Submission store backend for the web app')
@allowed([
  'sqlite'
])
param submissionStore string = 'sqlite'

@description('Filesystem path for the SQLite submissions database file')
param submissionsDbPath string = '/home/data/soc-triage/submissions.db'

@description('SOC webhook URL (optional)')
@secure()
param socWebhookUrl string = ''

@description('SOC webhook token (optional)')
@secure()
param socWebhookToken string = ''

var appInsightsName = '${prefix}-appi'
var appServicePlanName = '${prefix}-asp'
var webAppName = toLower(replace('${prefix}-soc-web', '_', '-'))
var keyVaultName = toLower(take(replace('${prefix}-kv', '_', '-'), 24))
var socWebhookUrlSetting = empty(socWebhookUrl) ? [] : [
  {
    name: 'SOC_WEBHOOK_URL'
    value: '@Microsoft.KeyVault(SecretUri=${socWebhookUrlSecret!.properties.secretUriWithVersion})'
  }
]
var socWebhookTokenSetting = empty(socWebhookToken) ? [] : [
  {
    name: 'SOC_WEBHOOK_TOKEN'
    value: '@Microsoft.KeyVault(SecretUri=${socWebhookTokenSecret!.properties.secretUriWithVersion})'
  }
]

resource appInsights 'Microsoft.Insights/components@2020-02-02' = {
  name: appInsightsName
  location: location
  kind: 'web'
  properties: {
    Application_Type: 'web'
  }
}

resource appServicePlan 'Microsoft.Web/serverfarms@2023-12-01' = {
  name: appServicePlanName
  location: location
  kind: 'linux'
  sku: {
    name: appServiceSku
    tier: appServiceTier
    capacity: 1
  }
  properties: {
    reserved: true
  }
}

resource keyVault 'Microsoft.KeyVault/vaults@2023-07-01' = {
  name: keyVaultName
  location: location
  properties: {
    enableRbacAuthorization: true
    tenantId: subscription().tenantId
    sku: {
      family: 'A'
      name: 'standard'
    }
    publicNetworkAccess: 'Enabled'
  }
}

resource socWebhookUrlSecret 'Microsoft.KeyVault/vaults/secrets@2023-07-01' = if (!empty(socWebhookUrl)) {
  parent: keyVault
  name: 'soc-webhook-url'
  properties: {
    value: socWebhookUrl
  }
}

resource socWebhookTokenSecret 'Microsoft.KeyVault/vaults/secrets@2023-07-01' = if (!empty(socWebhookToken)) {
  parent: keyVault
  name: 'soc-webhook-token'
  properties: {
    value: socWebhookToken
  }
}

resource webApp 'Microsoft.Web/sites@2023-12-01' = {
  name: webAppName
  location: location
  kind: 'app,linux'
  identity: {
    type: 'SystemAssigned'
  }
  properties: {
    httpsOnly: true
    serverFarmId: appServicePlan.id
    siteConfig: {
      linuxFxVersion: linuxFxVersion
      ftpsState: 'Disabled'
      minTlsVersion: '1.2'
      appSettings: concat([
        {
          name: 'WEBSITES_PORT'
          value: '8080'
        }
        {
          name: 'APP_ENV'
          value: 'production'
        }
        {
          name: 'SCM_DO_BUILD_DURING_DEPLOYMENT'
          value: 'true'
        }
        {
          name: 'WEBSITES_ENABLE_APP_SERVICE_STORAGE'
          value: 'true'
        }
        {
          name: 'APPLICATIONINSIGHTS_CONNECTION_STRING'
          value: appInsights.properties.ConnectionString
        }
        {
          name: 'SUBMISSION_STORE'
          value: submissionStore
        }
        {
          name: 'SUBMISSIONS_DB_PATH'
          value: submissionsDbPath
        }
      ], socWebhookUrlSetting, socWebhookTokenSetting)
    }
  }
}

output webAppName string = webApp.name
output webAppDefaultHostName string = webApp.properties.defaultHostName
output keyVaultName string = keyVault.name
