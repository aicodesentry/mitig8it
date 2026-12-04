const { GitHubGrpcClient } = require('../clients/githubGrpcClient');

// The GitHub adapter is reached only over gRPC. The gRPC client reads its target
// (GITHUB_GRPC_URL, default github-service:50051) and attaches the shared secret as
// x-internal-secret call metadata on every call. The secret is checked here as well so
// a misconfigured deployment fails when the client is built, not on the first call.
class GitHubRemediationClient {
  constructor({
    secret = process.env.GITHUB_SERVICE_INTERNAL_SECRET,
    grpcClient = null,
  } = {}) {
    if (!grpcClient && !secret) throw new Error('GitHub remediation dependency is not configured');
    this.grpc = grpcClient || new GitHubGrpcClient(process.env.GITHUB_GRPC_URL);
  }
  async snapshot(payload) { return this.grpc.snapshotRemediation(payload); }
  async createCheckRun(payload) { return this.grpc.createRemediationCheckRun(payload); }
  // One residual report comment per action, updated in place when it already exists.
  async publishComment(payload) { return this.grpc.publishRemediationComment(payload); }
  // Verified fix sections under this app's own inline finding comments, one per
  // candidate and finding, each updated in place by its candidate marker.
  async publishFindingFixSections(payload) { return this.grpc.publishFindingFixSections(payload); }
}
module.exports = { GitHubRemediationClient };
