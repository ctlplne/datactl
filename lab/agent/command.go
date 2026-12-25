package agent

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/ctlplne/datactl/lab/cli"
)

type headerFlags map[string]string

func (h headerFlags) String() string { return fmt.Sprint(map[string]string(h)) }
func (h headerFlags) Set(v string) error {
	k, val, ok := strings.Cut(v, "=")
	if !ok || k == "" {
		return fmt.Errorf("header %q must be NAME=VALUE", v)
	}
	h[k] = val
	return nil
}

// Commands returns `agent run`.
func Commands() []cli.Command {
	var (
		cfg     Config
		file    string
		headers = headerFlags{}
	)
	return []cli.Command{{
		Name:    "agent run",
		Summary: "run the sample support agent: orders.get over MCP, a model call, optional upload; print a JSON result",
		Flags: func(fs *flag.FlagSet) {
			fs.Usage = func() {
				fmt.Fprint(fs.Output(), `Usage: datactl-lab agent run [--config FILE.json] --mcp-url URL --model-url BASE --model NAME --order-id N [flags]

Calls tool orders.get through the MCP server, builds the prompt only from what the
tool returned, calls the model over plain HTTP and prints one JSON result: answer,
status codes, refusal details (problem documents or MCP errors), timings (model
first byte and total, in ms) and the tool result it saw.

API styles and paths (appended to --model-url unless --model-path is set):
  openai            /chat/completions       (include /v1 in the base URL)
  openai-responses  /responses
  anthropic         /v1/messages
  ollama            /api/chat

Exit code: 0 the business answer was obtained, 3 the gateway refused a step (MCP,
model or upload; the result names which), 1 any other error.

A JSON config file uses the keys mcp_url, model_base_url, model_path, api, model,
bearer_token, headers, order_id, stream, attachment, upload_url, timeout_seconds;
flags that are set take precedence.

Flags:
`)
				fs.PrintDefaults()
			}
			fs.StringVar(&file, "config", "", "JSON configuration file")
			fs.StringVar(&cfg.MCPURL, "mcp-url", "", "MCP Streamable HTTP endpoint")
			fs.StringVar(&cfg.ModelURL, "model-url", "", "model API base URL")
			fs.StringVar(&cfg.ModelPath, "model-path", "", "override the request path of the API style")
			fs.StringVar(&cfg.API, "api", "", "openai (default), openai-responses, anthropic or ollama")
			fs.StringVar(&cfg.Model, "model", "", "model name, for example double-summarize")
			fs.StringVar(&cfg.Token, "token", "", "bearer token for every request")
			fs.Var(headers, "header", "extra header NAME=VALUE for every request, for example Datactl-Grant=...; repeatable")
			fs.IntVar(&cfg.OrderID, "order-id", 0, "order to look up")
			fs.BoolVar(&cfg.Stream, "stream", false, "ask the model for a streamed answer")
			fs.StringVar(&cfg.Attachment, "attachment", "", "file to include in the model request")
			fs.StringVar(&cfg.UploadURL, "upload-url", "", "POST the result here as multipart")
			fs.IntVar(&cfg.TimeoutSec, "timeout", 0, "overall timeout in seconds (default 60)")
		},
		Run: func(ctx context.Context, _ []string) error {
			for k, v := range headers {
				if cfg.Headers == nil {
					cfg.Headers = map[string]string{}
				}
				cfg.Headers[k] = v
			}
			if file != "" {
				var fc Config
				b, err := os.ReadFile(file)
				if err != nil {
					return err
				}
				if err := json.Unmarshal(b, &fc); err != nil {
					return fmt.Errorf("read %s: %w", file, err)
				}
				merge(&cfg, fc)
			}
			if cfg.MCPURL == "" || cfg.ModelURL == "" || cfg.Model == "" || cfg.OrderID == 0 {
				return fmt.Errorf("--mcp-url, --model-url, --model and --order-id are required")
			}
			res := Run(ctx, cfg)
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			enc.SetEscapeHTML(false)
			if err := enc.Encode(res); err != nil {
				return err
			}
			if res.ExitCode != ExitOK {
				os.Exit(res.ExitCode)
			}
			return nil
		},
	}}
}

// merge fills zero fields of dst from src; set flags win over the file.
func merge(dst *Config, src Config) {
	if dst.MCPURL == "" {
		dst.MCPURL = src.MCPURL
	}
	if dst.ModelURL == "" {
		dst.ModelURL = src.ModelURL
	}
	if dst.ModelPath == "" {
		dst.ModelPath = src.ModelPath
	}
	if dst.API == "" {
		dst.API = src.API
	}
	if dst.Model == "" {
		dst.Model = src.Model
	}
	if dst.Token == "" {
		dst.Token = src.Token
	}
	if dst.OrderID == 0 {
		dst.OrderID = src.OrderID
	}
	dst.Stream = dst.Stream || src.Stream
	if dst.Attachment == "" {
		dst.Attachment = src.Attachment
	}
	if dst.UploadURL == "" {
		dst.UploadURL = src.UploadURL
	}
	if dst.TimeoutSec == 0 {
		dst.TimeoutSec = src.TimeoutSec
	}
	for k, v := range src.Headers {
		if dst.Headers == nil {
			dst.Headers = map[string]string{}
		}
		if _, ok := dst.Headers[k]; !ok {
			dst.Headers[k] = v
		}
	}
}
