@description('Name of the Azure Container App.')
param appName string = 'revilay-${uniqueString(resourceGroup().id)}'

@description('Azure region for all resources.')
param location string = resourceGroup().location

@description('Public container image to deploy.')
param containerImage string = 'ghcr.io/fireschnupfen/revilay:latest'

@description('Autodesk Platform Services (APS) Client ID.')
param apsClientId string

@secure()
@description('Autodesk Platform Services (APS) Client Secret.')
param apsClientSecret string

@secure()
@description('Alphanumeric HMAC secret for APS Webhooks (auto-generated if left empty).')
param apsWebhookSecret string = ''

@description('Optional ACC Hub / Account UUID (`APS_HUB_ID`) to pin all requests to your hub.')
param apsHubId string = ''

@secure()
@description('Optional static API key for headless `/api/tasks/*` cron jobs (`x-api-key` header).')
param revilayApiKey string = ''

var effectiveWebhookSecret = !empty(apsWebhookSecret)
  ? apsWebhookSecret
  : '${uniqueString(resourceGroup().id, appName, 'wh1')}${uniqueString(subscription().id, appName, 'wh2')}'

var effectiveApiKey = !empty(revilayApiKey)
  ? revilayApiKey
  : '${uniqueString(resourceGroup().id, appName, 'ak1')}${uniqueString(subscription().id, appName, 'ak2')}'

var envName = '${appName}-env'

resource containerAppEnv 'Microsoft.App/managedEnvironments@2024-03-01' = {
  name: envName
  location: location
  properties: {}
}

resource containerApp 'Microsoft.App/containerApps@2024-03-01' = {
  name: appName
  location: location
  properties: {
    managedEnvironmentId: containerAppEnv.id
    configuration: {
      activeRevisionsMode: 'Single'
      ingress: {
        external: true
        targetPort: 8080
        transport: 'auto'
        allowInsecure: false
      }
      secrets: [
        {
          name: 'aps-client-secret'
          value: apsClientSecret
        }
        {
          name: 'aps-webhook-secret'
          value: effectiveWebhookSecret
        }
        {
          name: 'revilay-api-key'
          value: effectiveApiKey
        }
      ]
    }
    template: {
      containers: [
        {
          name: 'revilay'
          image: containerImage
          resources: {
            cpu: json('0.5')
            memory: '1Gi'
          }
          env: [
            {
              name: 'PORT'
              value: '8080'
            }
            {
              name: 'APS_CLIENT_ID'
              value: apsClientId
            }
            {
              name: 'APS_CLIENT_SECRET'
              secretRef: 'aps-client-secret'
            }
            {
              name: 'APS_WEBHOOK_SECRET'
              secretRef: 'aps-webhook-secret'
            }
            {
              name: 'REVILAY_API_KEY'
              secretRef: 'revilay-api-key'
            }
            {
              name: 'REQUIRE_WEBHOOK_SIGNATURE'
              value: 'true'
            }
            {
              name: 'REVILAY_AUTO_BOOTSTRAP'
              value: 'true'
            }
            {
              name: 'APS_HUB_ID'
              value: apsHubId
            }
          ]
          probes: [
            {
              type: 'Liveness'
              httpGet: {
                path: '/api/health'
                port: 8080
              }
              initialDelaySeconds: 5
              periodSeconds: 30
            }
          ]
        }
      ]
      scale: {
        minReplicas: 0
        maxReplicas: 5
      }
    }
  }
}

output revilayBaseUrl string = 'https://${containerApp.properties.configuration.ingress.fqdn}'
output revilayWebhookUrl string = 'https://${containerApp.properties.configuration.ingress.fqdn}/api/webhook'
output apsOAuthCallbackUrl string = 'https://${containerApp.properties.configuration.ingress.fqdn}/api/auth/callback'
