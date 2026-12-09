// 사용자·팀 관리 (admin 전용). 인증은 IdP가 하고, 역할과 팀 소속은 여기서 정한다 (D-051).
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { api, unwrap } from "../api/client";
import type { AppUser, Team } from "../api/types";
import { ROLE_LABEL, useAuth, type Role } from "../auth";
import { Badge, Button, Card, Chip, EmptyState, Field, InlineError, Input, Modal, PageHeader, Pagination, QueryView, Select, Table, cx, td, th } from "../components/ui";
import { fmtDate, fmtRelative } from "../lib/format";
import { Link, useSearchParams } from "../router";

const ROLES: Role[] = ["viewer", "operator", "admin"];
const ROLE_HINT: Record<Role, string> = {
  viewer: "조회만",
  operator: "스캔 실행·취소, Finding 상태 변경",
  admin: "전체 (대상·스코프·설정·AWS·사용자·감사 로그)",
};
const PAGE = 50;

function useTeams() {
  return useQuery({ queryKey: ["teams"], queryFn: () => unwrap(api.GET("/api/v1/teams")) });
}

function RoleBadge({ role }: { role: string | null | undefined }) {
  if (!role) return <Badge className="border-amber-700/60 bg-amber-950/40 text-amber-200">역할 없음</Badge>;
  const tone = role === "admin" ? "border-rose-800/60 bg-rose-950/40 text-rose-200" : role === "operator" ? "border-sky-800/60 bg-sky-950/40 text-sky-200" : "border-slate-700 bg-slate-800 text-slate-200";
  return <Badge className={tone}>{ROLE_LABEL[role as Role]}</Badge>;
}

function EditUser({ user, teams, onClose }: { user: AppUser; teams: Team[]; onClose: () => void }) {
  const qc = useQueryClient();
  const { principal } = useAuth();
  const self = principal?.user_id === user.id;
  const [role, setRole] = useState<string>(user.role ?? "");
  const [active, setActive] = useState(user.active);
  const [teamIds, setTeamIds] = useState<number[]>(user.teams.map((t) => t.id));
  const save = useMutation({
    mutationFn: () =>
      unwrap(
        api.PATCH("/api/v1/users/{user_id}", {
          params: { path: { user_id: user.id } },
          body: { role: (role || null) as Role | null, active, team_ids: teamIds },
        }),
      ),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["users"] });
      qc.invalidateQueries({ queryKey: ["teams"] });
      qc.invalidateQueries({ queryKey: ["me"] });
      onClose();
    },
  });
  return (
    <Modal
      title={`사용자 편집: ${user.email ?? user.username ?? user.sub}`}
      onClose={onClose}
      footer={
        <>
          <Button onClick={onClose}>취소</Button>
          <Button variant="primary" busy={save.isPending} onClick={() => save.mutate()}>
            저장
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        <Field label="역할" htmlFor="user-role" hint={role ? ROLE_HINT[role as Role] : "역할이 없으면 로그인만 되고 아무것도 볼 수 없습니다."}>
          <Select id="user-role" value={role} onChange={(e) => setRole(e.target.value)} disabled={self}>
            <option value="">역할 없음 (접근 불가)</option>
            {ROLES.map((r) => (
              <option key={r} value={r}>
                {ROLE_LABEL[r]} ({r})
              </option>
            ))}
          </Select>
        </Field>
        {self && <p className="text-xs text-slate-500">자기 자신의 역할을 낮추거나 비활성화할 수는 없습니다.</p>}
        <label className="flex items-center gap-2 text-sm text-slate-200">
          <input type="checkbox" checked={active} disabled={self} onChange={(e) => setActive(e.target.checked)} />
          활성 (끄면 로그인해도 모든 요청이 거부됩니다)
        </label>
        <fieldset className="space-y-2">
          <legend className="text-sm font-medium text-slate-200">팀</legend>
          <p className="text-xs text-slate-500">관리자가 아닌 사용자는 소속 팀의 스코프 규칙 안에 있는 대상·자산만 봅니다.</p>
          {teams.length === 0 && <p className="text-xs text-slate-500">아직 팀이 없습니다. 아래 팀 카드에서 먼저 만드세요.</p>}
          <div className="flex flex-wrap gap-2">
            {teams.map((t) => (
              <Chip key={t.id} active={teamIds.includes(t.id)} onClick={() => setTeamIds((ids) => (ids.includes(t.id) ? ids.filter((x) => x !== t.id) : [...ids, t.id]))}>
                {t.name}
              </Chip>
            ))}
          </div>
        </fieldset>
        <InlineError error={save.error} />
      </div>
    </Modal>
  );
}

function UsersCard() {
  const [params, setParams] = useSearchParams();
  const pending = params.get("pending") === "1";
  const roleFilter = params.get("role") ?? "";
  const offset = Number(params.get("offset") ?? 0);
  const [q, setQ] = useState(params.get("q") ?? "");
  const teams = useTeams();
  const [editing, setEditing] = useState<AppUser | null>(null);
  const query = {
    q: params.get("q") || undefined,
    role: (roleFilter || undefined) as Role | undefined,
    no_role: pending || undefined,
    limit: PAGE,
    offset,
  };
  const users = useQuery({
    queryKey: ["users", query],
    queryFn: () => unwrap(api.GET("/api/v1/users", { params: { query } })),
  });
  const setParam = (k: string, v: string | null) => {
    const next = new URLSearchParams(params);
    if (v) next.set(k, v);
    else next.delete(k);
    next.delete("offset");
    setParams(next);
  };
  return (
    <Card title="사용자">
      <div className="mb-4 flex flex-wrap items-center gap-2">
        <Chip active={pending} onClick={() => setParam("pending", pending ? null : "1")}>
          승인 대기 (역할 없음)
        </Chip>
        <Select aria-label="역할 필터" className="w-36" value={roleFilter} onChange={(e) => setParam("role", e.target.value || null)}>
          <option value="">모든 역할</option>
          {ROLES.map((r) => (
            <option key={r} value={r}>
              {ROLE_LABEL[r]}
            </option>
          ))}
        </Select>
        <form
          className="flex gap-2"
          onSubmit={(e) => {
            e.preventDefault();
            setParam("q", q.trim() || null);
          }}
        >
          <Input aria-label="사용자 검색" className="w-56" placeholder="이메일·이름 검색" value={q} onChange={(e) => setQ(e.target.value)} />
          <Button type="submit">검색</Button>
        </form>
      </div>
      <QueryView query={users} isEmpty={(d) => d.items.length === 0} empty={<EmptyState title="사용자가 없습니다">사용자는 처음 SSO로 로그인하면 여기에 나타납니다.</EmptyState>}>
        {(d) => (
          <>
            <Table>
              <thead>
                <tr>
                  <th className={th}>사용자</th>
                  <th className={th}>역할</th>
                  <th className={th}>팀</th>
                  <th className={th}>마지막 로그인</th>
                  <th className={th}></th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800">
                {d.items.map((u) => (
                  <tr key={u.id} className={cx(!u.active && "opacity-50")} data-testid={`user-row-${u.email ?? u.sub}`}>
                    <td className={td}>
                      <p className="text-slate-100">{u.name || u.username || u.sub}</p>
                      <p className="text-xs text-slate-500">{u.email ?? "(이메일 없음)"}</p>
                    </td>
                    <td className={td}>
                      <RoleBadge role={u.role} />
                      {!u.active && <Badge className="ml-1 border-slate-700 text-slate-400">비활성</Badge>}
                    </td>
                    <td className={td}>{u.teams.length ? u.teams.map((t) => t.name).join(", ") : <span className="text-slate-500">—</span>}</td>
                    <td className={td} title={u.last_login_at ? fmtDate(u.last_login_at) : undefined}>
                      {u.last_login_at ? fmtRelative(u.last_login_at) : "—"}
                    </td>
                    <td className={cx(td, "text-right")}>
                      <Button size="sm" onClick={() => setEditing(u)} disabled={!teams.data}>
                        편집
                      </Button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </Table>
            <Pagination total={d.total} limit={PAGE} offset={offset} onChange={(o) => setParam("offset", o ? String(o) : null)} />
          </>
        )}
      </QueryView>
      {editing && teams.data && <EditUser user={editing} teams={teams.data} onClose={() => setEditing(null)} />}
    </Card>
  );
}

function TeamsCard() {
  const qc = useQueryClient();
  const teams = useTeams();
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const invalidate = () => {
    qc.invalidateQueries({ queryKey: ["teams"] });
    qc.invalidateQueries({ queryKey: ["users"] });
  };
  const create = useMutation({
    mutationFn: () => unwrap(api.POST("/api/v1/teams", { body: { name: name.trim(), description: description.trim() || null } })),
    onSuccess: () => {
      setName("");
      setDescription("");
      invalidate();
    },
  });
  const remove = useMutation({
    mutationFn: (id: number) => unwrap(api.DELETE("/api/v1/teams/{team_id}", { params: { path: { team_id: id } } })),
    onSuccess: invalidate,
  });
  return (
    <Card title="팀">
      <p className="mb-4 text-sm text-slate-400">
        팀 소유의 스코프 규칙(<Link to="/settings" className="text-sky-400 hover:underline">Settings → 스코프</Link>)이 그 팀 사용자의 가시 범위를 정합니다. 어떤 팀
        allow에도 들지 않거나 deny 규칙에 걸리는 대상은 관리자만 봅니다.
      </p>
      <form
        className="mb-4 flex flex-wrap items-end gap-2"
        onSubmit={(e) => {
          e.preventDefault();
          if (name.trim()) create.mutate();
        }}
      >
        <Field label="팀 이름" htmlFor="team-name">
          <Input id="team-name" className="w-48" value={name} onChange={(e) => setName(e.target.value)} placeholder="예: web-platform" />
        </Field>
        <Field label="설명 (선택)" htmlFor="team-desc">
          <Input id="team-desc" className="w-72" value={description} onChange={(e) => setDescription(e.target.value)} />
        </Field>
        <Button type="submit" variant="primary" busy={create.isPending} disabled={!name.trim()} className="shrink-0 whitespace-nowrap">
          팀 만들기
        </Button>
      </form>
      <InlineError error={create.error ?? remove.error} />
      <QueryView query={teams} isEmpty={(d) => d.length === 0} empty={<EmptyState title="팀이 없습니다" />}>
        {(d) => (
          <Table>
            <thead>
              <tr>
                <th className={th}>팀</th>
                <th className={th}>구성원</th>
                <th className={th}>스코프 규칙</th>
                <th className={th}></th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800">
              {d.map((t) => (
                <tr key={t.id} data-testid={`team-row-${t.name}`}>
                  <td className={td}>
                    <p className="text-slate-100">{t.name}</p>
                    {t.description && <p className="text-xs text-slate-500">{t.description}</p>}
                  </td>
                  <td className={td}>{t.members?.length ? t.members.map((m) => m.name).join(", ") : <span className="text-slate-500">—</span>}</td>
                  <td className={td}>{t.rule_count}</td>
                  <td className={cx(td, "text-right")}>
                    <Button
                      size="sm"
                      variant="danger"
                      disabled={!!t.rule_count}
                      title={t.rule_count ? "이 팀 소유의 스코프 규칙을 먼저 삭제하세요" : undefined}
                      busy={remove.isPending && remove.variables === t.id}
                      onClick={() => window.confirm(`팀 '${t.name}'을(를) 삭제할까요? 구성원의 팀 소속도 함께 해제됩니다.`) && remove.mutate(t.id)}
                    >
                      삭제
                    </Button>
                  </td>
                </tr>
              ))}
            </tbody>
          </Table>
        )}
      </QueryView>
    </Card>
  );
}

export default function Users() {
  return (
    <div className="space-y-6">
      <PageHeader title="Users & Teams" description="SSO로 처음 로그인한 사용자는 역할 없이 등록됩니다. 역할과 팀을 지정해야 화면을 볼 수 있습니다." />
      <UsersCard />
      <TeamsCard />
    </div>
  );
}
