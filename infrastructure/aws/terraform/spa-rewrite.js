// CloudFront Function (viewer-request) for the S3 behaviors.
// Paths whose last segment has no file extension are SPA routes: serve /index.html.
function handler(event) {
  var request = event.request;
  var uri = request.uri;
  var last = uri.substring(uri.lastIndexOf('/') + 1);
  if (last.indexOf('.') === -1) {
    request.uri = '/index.html';
  }
  return request;
}
