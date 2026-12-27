# Portal access control

Open **Access control** to manage roles, user groups and signed-in users.
The **Manage users, groups and all role grants** action is required. Anyone
with this action can grant any role, including Owner; assign it only to access
administrators. The local recovery administrator always retains access.

## Default roles

| Role | Initial permissions |
| --- | --- |
| Owner | Every portal action; reserved and cannot be edited or deleted |
| Admin | Every portal action; editable |
| Policy Editor | View dashboard, catalogue and policies; edit policies and DLP; submit approvals; export policy documents |
| Approver | View dashboard, catalogue and policies; approve another person's changes |
| Auditor | View dashboard, catalogue, policies, settings and audit; export audit |
| Viewer | View dashboard and catalogue |

Each action is a separate checkbox on a role. Create a custom role to grant,
for example, View settings and Change enforcement mode without granting Change
settings and kill switches. Include the relevant View action so the user can
open the page containing an action. Roles combine across all matching groups.
No group match means no portal access; there is no implicit Viewer fallback.

## Assigning people

1. Have the person sign in once. Their name, email and stable identity-provider
   user ID appear in Users, even if they do not yet have access.
2. Create or edit a user group. Select its roles and people, then save it.
3. Alternatively, enter exact identity-provider group IDs or app-role values,
   one per line. People presenting those claims at sign-in join that group.

Membership uses the stable user ID rather than an editable email address.
Creating a role or group does not create credentials. Authentication remains
with the configured identity provider; the existing local administrator is
reserved for recovery. SCIM 2.0 users and groups persist in SQLite and SCIM
groups can be mapped onto portal access groups in **Identity & Entra ID**
(`/ui/identity`); IdP sign-in group claims continue to govern OIDC sessions.

Role grants and local group membership are evaluated on every action, so
changes apply to active sessions. Changed IdP claims require a new sign-in.
Disable a user to deny access immediately and revoke their sessions. Re-enabling
requires a fresh sign-in. You cannot disable yourself or the recovery account.
The UI prevents an access administrator from removing their own access-management
permission; another administrator can perform that removal.

Delete a group's role assignment before deleting that role. The Owner role
always keeps all actions. Built-in roles other than Owner and their groups can
be edited. Existing `MAGPIE_ROLE_*` mappings and the `Magpie.*` app roles created by
`./magpie.sh sso` seed the initial groups; after that,
the UI owns them. Changes survive restarts and redeployments.

## Enforcement for a group

Each group has its own enforcement setting:

| Setting | What traffic for that group does |
| --- | --- |
| Follow organisation | Uses the organisation default in Settings |
| Trial | Records the would-be action and leaves traffic unchanged |
| Enforcing | Applies the configured actions to this group only |

Match people by their signed-in user, or add the gateway key name (the name on
the virtual API key, such as `justin`). A key named `justin` also matches a
member whose email starts with `justin@`. Requests with no person follow the
organisation default. When someone is in both an enforcing group and a trial
group, enforcement wins. Saving one group does not change the others, and a
group can be switched back to trial immediately.

Use **Settings → Guardrail mode → Apply mode** to switch the organisation
default between Log-only and Enforcement. This requires Change enforcement mode
and is independent of permission to edit policy settings. It affects new
requests that are not covered by a group's own setting. Mode changes and all
access changes are committed atomically with their audit events.

Runtime mode, roles, groups and portal users are stored separately from imported
policy documents. Policy imports and rollbacks cannot overwrite them. Imports
are restricted to policy, DLP, approval, provider, agent and argument-rule
documents. Imports validate the entire batch, ignore supplied authors and revision
numbers, and use the normal second-person approval setting. Imported approval
records always enter the approval queue as pending, even if the file says approved.
The import action is initially granted only to Owner and Admin. Only active
document upserts are accepted; inactive records and duplicate IDs are rejected.

Approving a request checks both its recorded submitter and its business owner.
Only pending, active, valid requests can be approved. Invalid or expired dates
never grant access, and inactive approval records are ignored by enforcement.
Revisions created against an older document are rejected when reviewed, allowing
the author to submit a fresh change. Rollback requires permission for the specific
document type, operates only on its latest active revision, and creates a new
revision through the approval gate. Kill-switch changes remain immediate; approval
record rollbacks always need a second person. Revision and document writes are atomic.

Both login URLs redirect valid sessions to their permitted home screen. Revoked
or invalid sessions can still reach sign-in. The browser also checks the session
before rendering login after in-app navigation.
SSO attempts expire after ten minutes and their callback must carry the same
HttpOnly, SameSite login-state cookie issued to the initiating browser.

Back up the SQLite database to preserve access configuration and users; the
policy JSON export does not include these runtime controls. The new tables are
created automatically during upgrade. Existing deployments start with their
current deployment mode and role mappings. Existing SSO sessions may need to
sign in again so their user records and verified group claims can be registered.
