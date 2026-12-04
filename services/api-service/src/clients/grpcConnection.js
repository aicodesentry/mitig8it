const grpc = require('@grpc/grpc-js');
const requestContext = require('../utils/requestContext');

// Internal gRPC runs in plaintext on the private compose network. Every call is
// authenticated by the shared `x-internal-secret` contract
// (docs/runbooks/internal-grpc-auth.md), checked by each server's interceptor.
function createInternalGrpcMetadata(secret) {
  if (!secret) {
    throw new Error('Internal service auth is not configured');
  }
  // grpc-js includes illegal metadata values in its validation error. Validate
  // first so a misconfigured secret cannot be copied into an error or log.
  if (typeof secret !== 'string' || !/^[\x20-\x7e]+$/.test(secret)) {
    throw new Error('Internal service auth must use printable ASCII characters');
  }
  const metadata = requestContext.toGrpcMetadata(grpc.Metadata);
  metadata.set('x-internal-secret', secret);
  return metadata;
}

// Targets are `host:port`. A URL is accepted for convenience and reduced to its
// host and port; it must name a port because there is no scheme default to fall back on.
function normalizeGrpcTarget(rawTarget, fallbackTarget) {
  const value = rawTarget || fallbackTarget;
  if (!value) {
    return '';
  }

  if (value.startsWith('http://') || value.startsWith('https://')) {
    const url = new URL(value);
    if (!url.port) {
      throw new Error(`gRPC target ${url.hostname} must include a port`);
    }
    return url.host;
  }

  return value;
}

function createGrpcClientConfig({ target, fallbackTarget }) {
  return {
    target: normalizeGrpcTarget(target, fallbackTarget),
    credentials: grpc.credentials.createInsecure(),
  };
}

module.exports = {
  createGrpcClientConfig,
  createInternalGrpcMetadata,
  normalizeGrpcTarget,
};
