-- Send an absolute-form request line to a forward proxy at the URL host.
-- wrk.target is http://127.0.0.1:18080/ (the proxy); the request-target names
-- the origin. Override TARGET with -H? Use environment variable PROXY_PATH.
function request()
  local origin = os.getenv("ORIGIN_URL") or "http://127.0.0.1:19000/"
  return wrk.format("GET", origin, {["Host"] = "127.0.0.1:19000"})
end
