// The secret stays in a file at the site. The chart mounts the worker's Secret
// outside the directory that source credentials are allowed to name.
export function workerCommands(server: string, opaque: boolean) {
  const url = new URL(server);
  const origin = url.protocol === "https:" ? url.origin : "https://datactl.example.com";
  const allow = "db.example.internal:5432";
  const names = opaque ? " --names-key ./names.key" : "";
  const overlay = opaque ? `cat > worker-names.yaml <<'YAML'
services:
  worker:
    environment:
      DATACTL_WORKER_NAMES_KEY: /run/datactl/names.key
    volumes:
      - {type: bind, source: ./names.key, target: /run/datactl/names.key, read_only: true, bind: {create_host_path: false}}
YAML
` : "";
  return {
    package: `datactl worker --server '${origin}' --token-file ./worker.token --allow ${allow}${names}`,
    compose: `${overlay}DATACTL_SERVER_URL='${origin}' DATACTL_WORKER_ALLOW=${allow} docker compose -f worker.yaml${opaque ? " -f worker-names.yaml" : ""} up -d`,
    kubernetes: `kubectl create secret generic worker-token --from-file=token=./worker.token${opaque ? " --from-file=names.key=./names.key" : ""}
helm install datactl-site datactl-VERSION.tgz --set server.enabled=false --set worker.enabled=true --set worker.tokenSecret=worker-token --set-string worker.serverUrl='${origin}' --set 'worker.allow={${allow}}'${opaque ? " --set 'worker.extraEnv[0].name=DATACTL_WORKER_NAMES_KEY' --set 'worker.extraEnv[0].value=/secrets/worker/names.key'" : ""}`,
  };
}
