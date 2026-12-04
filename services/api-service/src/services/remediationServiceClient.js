const axios = require('axios');

// The repair service reads the shared internal secret from either the Authorization
// bearer or `x-internal-secret` (see services/remediation-service/src/main.py). Both
// carry it so either check passes.
class RemediationServiceClient {
  constructor({
    baseUrl = process.env.REMEDIATION_SERVICE_URL,
    secret = process.env.REMEDIATION_SERVICE_INTERNAL_SECRET,
  } = {}) {
    if (!baseUrl || !secret) throw new Error('Repair service dependency is not configured');
    this.client = axios.create({
      baseURL: baseUrl.replace(/\/$/, ''),
      timeout: Number(process.env.REMEDIATION_SERVICE_TIMEOUT_MS || 45000),
      headers: {
        'x-internal-secret': secret,
        Authorization: `Bearer ${secret}`,
        'Content-Type': 'application/json',
      },
    });
  }
  async repair(payload, traceContext = {}) {
    const response = await this.client.post('/v1/repair-stages', payload, { headers: traceContext });
    return response.data;
  }
  async getExecution(executionId, traceContext = {}) {
    const response = await this.client.get(`/v1/repair/${encodeURIComponent(executionId)}`, { headers: traceContext });
    return response.data;
  }
}
module.exports = { RemediationServiceClient };
