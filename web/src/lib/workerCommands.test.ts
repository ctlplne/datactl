import { describe, expect, it } from "vitest";
import { workerCommands } from "./workerCommands";

describe("worker setup", () => {
  it("keeps names keys at the site in each supported deployment", () => {
    const commands = workerCommands("https://hq.example.com:8443", true);
    for (const cmd of Object.values(commands)) {
      expect(cmd).toContain("https://hq.example.com:8443");
      expect(cmd).toContain("db.example.internal:5432");
      expect(cmd).toContain("names.key");
      expect(cmd).not.toContain("/etc/datactl/secrets");
    }
    expect(commands.package).toContain("--names-key ./names.key");
    expect(commands.compose).toContain("-f worker.yaml -f worker-names.yaml");
    expect(commands.kubernetes).toContain("worker.extraEnv[0].value=/secrets/worker/names.key");
  });

  it("never points a remote worker at the local evaluation server", () => {
    for (const cmd of Object.values(workerCommands("http://127.0.0.1:8470", false))) {
      expect(cmd).toContain("https://datactl.example.com");
      expect(cmd).not.toContain("names.key");
      expect(cmd).not.toContain("127.0.0.1");
    }
  });
});
