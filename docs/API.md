# Local API

The dashboard uses this API. It listens on 127.0.0.1 only and is for the
dashboard of the same version: it may change in any release. For scripts, use
the command line with `--json`.

## Access

1. `netra open --print` gives a link with a token that works once, within two
   minutes.
2. `POST /session` with that token returns a key and sets an HttpOnly,
   SameSite=Strict cookie.
3. Every other request needs both: the cookie, and the key in the header
   `X-Netra-Key`. Neither is accepted in the address.

A session ends after a time without use, at the latest after some hours, and
whenever Netra stops. Requests must name the exact address in `Host`, and
requests that change something must come from the same origin with a JSON body.
There are no CORS headers.

## Answers

Answers are JSON with `schema_version`. Lists that can be long take `limit` (at
most 500), `offset`, `search` and `network`, and return `items`, `total`,
`limit` and `offset`. `/changes` and `/findings` also take `run`. Errors have a `code` and a text in `error`:

| Status | `code` | Meaning |
|---|---|---|
| 400 | `input` | something in the request is wrong |
| 401 | `session` | no session |
| 403 | `denied`, `unconfirmed` | the scope, approval or network does not permit it |
| 403 | `origin` | the request did not come from the dashboard |
| 404 | `absent` | there is no such thing |
| 409 | `conflict` | not in this state, such as a second scanner |
| 405 | `method` | not possible here |
| 413 | `size` | the request is too large |
| 415 | `type` | not the expected kind of body |
| 421 | `host` | not addressed to 127.0.0.1 and the port |
| 429 | `busy` | too many jobs |
| 500 | `internal` | Netra failed; its log says why |
| 503 | `busy` | too many requests or open dashboards |
| 507 | `full` | the storage limit is reached |

## Endpoints

All are below `/api/v1`. With `place=ID`, every list, `/topology` and `/summary`
have the records of one place only, and `/import` puts the run there.

| Request | What it does |
|---|---|
| `POST /session`, `DELETE /session` | begin and end a session |
| `GET /events` | a stream that says when something changed |
| `GET /status`, `GET /doctor` | the process, its checks |
| `GET /settings`, `PUT /settings` | limits in use and saved; changes apply after a restart |
| `GET /networks`, `PUT /networks/{id}` | scanned networks; your name for one |
| `GET /places` | places with their networks and counts, and the networks this computer is on now |
| `PUT /places/{id}`, `DELETE /places/{id}` | its name; removes one that holds no scans |
| `PUT /networks/{id}/place` | puts a network in the place `id`, or in a new one called `name` |
| `PUT /runs/{id}/place` | puts an imported run in the place `id` |
| `GET /interfaces`, `GET /profiles` | what can be chosen |
| `POST /scopes/preview` | the exact plan and its digest; sends no traffic |
| `POST /scopes/approve` | approves the plan with that digest; `place` with an `id` or a `name` says where a new network belongs |
| `GET /approvals`, `POST /approvals/{id}/revoke` | approvals |
| `POST /scans` | starts an approved scan |
| `GET /jobs`, `GET /jobs/{id}`, `POST /jobs/{id}/cancel` | scans of this process |
| `POST /import` | Nmap XML as `application/xml` |
| `GET /runs`, `GET /runs/{id}`, `DELETE /runs/{id}` | runs |
| `GET /runs/{id}/observations` | the evidence of a run |
| `POST /runs/{id}/baseline`, `GET /baselines`, `DELETE /baselines/{id}` | baselines; the last takes a network ID |
| `GET /compare` | differences of the runs `before` and `after` |
| `GET /devices`, `PUT /devices/{id}` | devices; label and review mark |
| `GET /services`, `PUT /services/{id}` | services; review mark |
| `GET /endpoints`, `GET /topology` | web endpoints; the logical picture |
| `GET /summary` | open services counted by name, current findings by level, what the last scan added |
| `GET /applications`, `POST /applications` | your directory |
| `GET /applications/{id}`, `PUT /applications/{id}`, `DELETE /applications/{id}` | one application |
| `PUT /applications/{id}/links/{endpoint}`, `DELETE /applications/{id}/links/{endpoint}` | its endpoints |
| `GET /suggestions` | endpoints that may belong together |
| `GET /history` | what was recorded about `subject` |
| `GET /findings`, `POST /findings/{id}/acknowledge` | findings |
| `GET /changes`, `POST /changes/{id}/acknowledge` | changes |
| `GET /schedules`, `POST /schedules`, `PUT /schedules/{id}`, `DELETE /schedules/{id}` | schedules |
| `POST /schedules/{id}/disable`, `GET /schedules/events` | switch one off; what they did |
| `POST /monitor/start`, `POST /monitor/stop` | monitoring |
| `POST /reports` | a report as a download |
