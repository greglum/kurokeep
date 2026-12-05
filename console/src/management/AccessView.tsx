/**
 * Access: one guided grant form, every current grant, and the people who have signed in.
 * `#/access/grant/<principal id>` opens the form with that person chosen, which is the link the
 * no-access page hands to an operator.
 */
import { useState } from 'preact/hooks';
import { request, requestAll } from '../lib/api.ts';
import { useAction, useLoad, useLoadAll } from '../lib/hooks.ts';
import { href } from '../lib/router.ts';
import type { App, Principal, Resource } from '../lib/types.ts';
import { Page, Section, SubNav } from '../components/Page.tsx';
import { CopyButton, InlineConfirm, Time } from '../components/Controls.tsx';
import { DataTable } from '../components/Table.tsx';
import { ActionStatus, Empty, Show } from '../components/State.tsx';
import { GrantForm, type Options } from './GrantForm.tsx';
import { GrantList } from './GrantList.tsx';
import { GroupsView } from './GroupsView.tsx';
import { ApiKeysView } from './ApiKeysView.tsx';

const SECTIONS = [
  { id: 'grants', label: 'Grants' },
  { id: 'groups', label: 'Groups' },
  { id: 'keys', label: 'API keys' },
  { id: 'people', label: 'People' },
];

export function AccessView({ route }: { route: string[] }) {
  const section =
    route[0] === 'people'
      ? 'people'
      : route[0] === 'keys'
        ? 'keys'
        : route[0] === 'groups'
          ? 'groups'
          : 'grants';
  const preset = route[0] === 'grant' ? route[1] : undefined;
  const [version, setVersion] = useState(0);
  const [options, reloadOptions] = useLoad('access-options', async (signal) => {
    const [p, a, r] = await Promise.all([
      requestAll<Principal>('/admin/principals', { signal }),
      requestAll<App>('/admin/apps', { signal }),
      requestAll<Resource>('/admin/resources', { signal }),
    ]);
    const data: Options & { partial: boolean } = {
      principals: p.data.items,
      apps: a.data.items,
      resources: r.data.items,
      partial: p.data.truncated || a.data.truncated || r.data.truncated,
    };
    return { data, requestId: p.requestId };
  });
  return (
    <Page
      title="Access"
      intro={
        <p>
          A request to data or a model needs three grants: the person can open the app, and both the app and the person can use
          the resource.
        </p>
      }
    >
      <SubNav label="Access sections" base="access" current={section} items={SECTIONS} />
      {section === 'people' ? (
        <People />
      ) : (
        <Show load={options} label="Loading people, apps and resources" retry={reloadOptions} retryFocus="grant-form">
          {(opts) => (
            <>
              {opts.partial && (
                <p class="notice notice-warn">
                  The console reads at most 10,000 people, apps and resources, and more exist. Some may be missing from the form.
                </p>
              )}
              {section === 'keys' ? (
                <ApiKeysView options={opts} />
              ) : section === 'groups' ? (
                <GroupsView options={opts} onGrantChange={() => setVersion((v) => v + 1)} />
              ) : (
                <>
                  <GrantForm key={preset ?? ''} options={opts} preset={preset} onDone={() => setVersion((v) => v + 1)} />
                  <GrantList options={opts} version={version} />
                </>
              )}
            </>
          )}
        </Show>
      )}
    </Page>
  );
}

function People() {
  const [list, reload] = useLoadAll<Principal>('principals', '/admin/principals');
  const [state, run] = useAction(
    (id: string, is_operator: boolean) =>
      request<Principal>(`/admin/principals/${encodeURIComponent(id)}`, { method: 'PATCH', body: { is_operator } }),
    reload,
  );
  const [statusState, setDisabled] = useAction(
    (id: string, disable: boolean) =>
      request<Principal>(`/admin/principals/${encodeURIComponent(id)}/${disable ? 'disable' : 'enable'}`, { method: 'POST', body: {} }),
    reload,
  );
  const busy = state.status === 'pending' || statusState.status === 'pending';
  return (
    <Section title="People" panel={false}>
      <p class="small">People appear after their first sign-in. Identity is the issuer and subject; a name is display only.</p>
      <ActionStatus state={state} pending="Saving" />
      <ActionStatus state={statusState} pending="Saving" />
      <Show load={list} label="Loading people" retry={reload}>
        {(page) =>
          page.items.length === 0 ? (
            <Empty>
              <p>No one has signed in yet.</p>
            </Empty>
          ) : (
            <>
              {page.truncated && <p class="small">Showing the first 10,000 people.</p>}
              <DataTable
                label="People table"
                rows={page.items}
                rowKey={(p) => p.id}
                columns={[
                  {
                    label: 'Person',
                    head: true,
                    cell: (p) => (
                      <>
                        {p.display_name || p.subject}
                        {p.is_operator && <span class="badge badge-ok badge-inline">Operator</span>}
                        {p.disabled_at && <span class="badge badge-off badge-inline">Disabled</span>}
                      </>
                    ),
                  },
                  {
                    label: 'Identity',
                    wrap: true,
                    cell: (p) => (
                      <>
                        <code>{p.subject}</code> <span class="dim">at {p.issuer}</span>
                      </>
                    ),
                  },
                  {
                    label: 'Last sign-in',
                    cell: (p) => (p.last_login_at ? <Time value={p.last_login_at} /> : <span class="dim">Never</span>),
                  },
                  {
                    label: 'Actions',
                    actions: true,
                    hiddenLabel: true,
                    cell: (p) => {
                      const who = p.display_name || p.subject;
                      return (
                        <span class="actions">
                          <a class="button button-small" href={href('access', 'grant', p.id)}>
                            Grant access<span class="visually-hidden"> to {who}</span>
                          </a>
                          <CopyButton text={p.id} label="Copy ID" detail={who} />
                          <InlineConfirm
                            label={
                              <>
                                {p.is_operator ? 'Remove operator' : 'Make operator'}
                                <span class="visually-hidden"> {who}</span>
                              </>
                            }
                            confirm={p.is_operator ? 'Remove' : 'Make operator'}
                            busy={busy}
                            onConfirm={() => void run(p.id, !p.is_operator)}
                          >
                            {p.is_operator ? 'They lose every operator page.' : 'Operators can change everything here.'}
                          </InlineConfirm>
                          <InlineConfirm
                            label={
                              <>
                                {p.disabled_at ? 'Enable' : 'Disable'}
                                <span class="visually-hidden"> {who}</span>
                              </>
                            }
                            confirm={p.disabled_at ? 'Enable' : 'Disable'}
                            busy={busy}
                            onConfirm={() => void setDisabled(p.id, !p.disabled_at)}
                          >
                            {p.disabled_at
                              ? 'They can sign in again and their API keys work again.'
                              : 'They are signed out everywhere, cannot sign in, and their API keys stop working.'}
                          </InlineConfirm>
                        </span>
                      );
                    },
                  },
                ]}
              />
            </>
          )
        }
      </Show>
    </Section>
  );
}
