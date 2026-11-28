#!/usr/bin/env node
/**
 * Operator admin CLI for listing submissions and processing deletion requests.
 *
 * Usage:
 *   CALL_FOR_DATA_URL=https://data.example.com ADMIN_API_TOKEN=... \
 *     node worker/scripts/admin.mjs list [--status completed] [--email user@example.com]
 *
 *   CALL_FOR_DATA_URL=https://data.example.com ADMIN_API_TOKEN=... \
 *     node worker/scripts/admin.mjs delete <submission_id> [--email user@example.com] [--reason "User request"]
 */

function usage(exitCode = 1) {
  console.error(`Usage:
  node worker/scripts/admin.mjs list [--status <status>] [--email <email>] [--handle <handle>] [--id <id>] [--limit <n>]
  node worker/scripts/admin.mjs delete <submission_id> [--email <verifyEmail>] [--reason <text>]

Environment variables:
  CALL_FOR_DATA_URL   Base URL of the deployed Worker (e.g. https://call-for-data.example.com)
  ADMIN_API_TOKEN     Bearer token configured as the Worker's ADMIN_API_TOKEN secret`);
  process.exit(exitCode);
}

function parseFlags(args) {
  const flags = {};
  const positional = [];
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    if (arg.startsWith('--')) {
      const key = arg.slice(2);
      const next = args[i + 1];
      if (!next || next.startsWith('--')) {
        flags[key] = 'true';
      } else {
        flags[key] = next;
        i += 1;
      }
    } else {
      positional.push(arg);
    }
  }
  return { flags, positional };
}

async function main() {
  const [, , command, ...rest] = process.argv;
  if (!command || command === '--help' || command === '-h') {
    usage(0);
  }

  const baseUrl = (process.env.CALL_FOR_DATA_URL || '').replace(/\/+$/, '');
  const token = process.env.ADMIN_API_TOKEN || '';
  if (!baseUrl || !token) {
    console.error('Error: CALL_FOR_DATA_URL and ADMIN_API_TOKEN environment variables are required.');
    usage(1);
  }

  const { flags, positional } = parseFlags(rest);

  if (command === 'list') {
    const params = new URLSearchParams();
    for (const key of ['status', 'email', 'handle', 'id', 'limit', 'offset']) {
      if (flags[key]) params.set(key, flags[key]);
    }
    const qs = params.toString() ? `?${params.toString()}` : '';
    const res = await fetch(`${baseUrl}/api/admin/submissions${qs}`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    const data = await res.json();
    if (!res.ok) {
      console.error(`HTTP ${res.status}:`, JSON.stringify(data, null, 2));
      process.exit(1);
    }
    console.log(JSON.stringify(data, null, 2));
    return;
  }

  if (command === 'delete') {
    const submissionId = positional[0];
    if (!submissionId) {
      console.error('Error: submission_id is required for delete.');
      usage(1);
    }
    const payload = {};
    if (flags.email) payload.verifyEmail = flags.email;
    if (flags.reason) payload.reason = flags.reason;

    const res = await fetch(
      `${baseUrl}/api/admin/submissions/${encodeURIComponent(submissionId)}/delete`,
      {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${token}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(payload),
      },
    );
    const data = await res.json();
    if (!res.ok) {
      console.error(`HTTP ${res.status}:`, JSON.stringify(data, null, 2));
      process.exit(1);
    }
    console.log(JSON.stringify(data, null, 2));
    return;
  }

  console.error(`Unknown command: ${command}`);
  usage(1);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
