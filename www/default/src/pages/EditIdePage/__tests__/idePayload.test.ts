import {
  nodesFromIde,
  type IdeConfigLike,
} from '../../../components/builder/elements/ide/ideNodesFromConfig';
import type { IdeRoutingConfig } from '../../../components/builder/elements/ide/idePanelData';
import { composeIdePayload } from '../idePayload';

const routing: IdeRoutingConfig = {
  availableListenAddresses: ['0.0.0.0:9000'],
  pathPrefixes: [{ id: 'ide', name: 'IDE', prefix: '/ide' }],
};

const sourceConfig: IdeConfigLike = {
  id: 'surf-1',
  name: 'Palette',
  description: 'central catalogue',
  listen_address: '0.0.0.0:9000',
  route: '/ide/team-palette',
  pipe_type: {
    type: 'ide_catalog',
    config: {
      members: [
        {
          pipe_id: 'llm-openai',
          mnemonic: 'fast',
          display_name: 'Fast',
          order: 0,
          default: true,
          expose: true,
        },
      ],
      client_auth: {
        provider: 'entra',
        tenant_id: 'tenant-abc',
        client_id: 'client-xyz',
        scopes: ['api://x/.default'],
      },
    },
  },
};

describe('composeIdePayload', () => {
  it('rebuilds the wire payload from the canvas, importing page name/description/status/id', () => {
    const nodes = nodesFromIde(sourceConfig, routing);
    const payload = composeIdePayload({
      id: 'surf-1',
      nodes,
      surfaceSize: { w: 840, h: 300 },
      view: null,
      name: 'Palette',
      description: 'central catalogue',
      enabled: true,
      integrations: [],
      createdAt: '2026-07-20T00:00:00.000Z',
    });

    expect(payload.id).toBe('surf-1');
    expect(payload.name).toBe('Palette');
    expect(payload.description).toBe('central catalogue');
    expect(payload.status).toBe('enabled');
    expect(payload.listen_address).toBe('0.0.0.0:9000');
    expect(payload.route).toBe('/ide/team-palette');
    expect(payload.created_at).toBe('2026-07-20T00:00:00.000Z');

    const pipeType = payload.pipe_type as {
      type: string;
      config: { members: Array<{ pipe_id: string; mnemonic?: string }>; client_auth?: unknown };
    };
    expect(pipeType.type).toBe('ide_catalog');
    expect(pipeType.config.members).toHaveLength(1);
    expect(pipeType.config.members[0].pipe_id).toBe('llm-openai');
    expect(pipeType.config.members[0].mnemonic).toBe('fast');
    expect(pipeType.config.client_auth).toEqual({
      provider: 'entra',
      tenant_id: 'tenant-abc',
      client_id: 'client-xyz',
      scopes: ['api://x/.default'],
    });
  });

  it('serialises a disabled surface as status "disabled" and omits an empty description', () => {
    const nodes = nodesFromIde({ ...sourceConfig, description: undefined }, routing);
    const payload = composeIdePayload({
      id: 'surf-1',
      nodes,
      surfaceSize: null,
      view: null,
      name: 'Palette',
      description: '   ',
      enabled: false,
      integrations: [],
      createdAt: '2026-07-20T00:00:00.000Z',
    });

    expect(payload.status).toBe('disabled');
    expect(payload.description).toBeUndefined();
  });

  it('includes source_auth when a caller-context node is present on the canvas', () => {
    const withAuth: IdeConfigLike = {
      ...sourceConfig,
      source_auth: {
        type: 'jwt_bearer',
        jwt_verification_strategy_id: 'strat-1',
        audiences: ['api://ide'],
        token_header: 'Authorization',
        token_scheme: 'Bearer',
      },
    };
    const nodes = nodesFromIde(withAuth, routing);
    const payload = composeIdePayload({
      id: 'surf-1',
      nodes,
      surfaceSize: null,
      view: null,
      name: 'Palette',
      description: 'central catalogue',
      enabled: true,
      integrations: [],
      createdAt: '2026-07-20T00:00:00.000Z',
    });
    expect(payload.source_auth).toEqual({
      type: 'jwt_bearer',
      jwt_verification_strategy_id: 'strat-1',
      audiences: ['api://ide'],
      token_header: 'Authorization',
      token_scheme: 'Bearer',
    });
  });

  const dispatchConfig = (nodes: ReturnType<typeof nodesFromIde>) => {
    const payload = composeIdePayload({
      id: 'surf-1',
      nodes,
      surfaceSize: null,
      view: null,
      name: 'Palette',
      description: 'central catalogue',
      enabled: true,
      integrations: [],
      createdAt: '2026-07-20T00:00:00.000Z',
    });
    return (payload.pipe_type as { config: Record<string, unknown> }).config;
  };

  it('round-trips Anthropic pass-through and omits it while off', () => {
    const on: IdeConfigLike = {
      ...sourceConfig,
      pipe_type: {
        ...sourceConfig.pipe_type,
        config: { ...sourceConfig.pipe_type!.config, anthropic_passthrough: { enabled: true } },
      },
    };
    expect(dispatchConfig(nodesFromIde(on, routing)).anthropic_passthrough).toEqual({
      enabled: true,
    });
    expect(
      dispatchConfig(nodesFromIde(sourceConfig, routing)).anthropic_passthrough
    ).toBeUndefined();
  });

  it('saves Anthropic pass-through switched on in the Catalogue panel', () => {
    const nodes = nodesFromIde(sourceConfig, routing).map(n =>
      n.id === 'ide-catalog' ? { ...n, config: { ...n.config, anthropic_passthrough: true } } : n
    );
    expect(dispatchConfig(nodes).anthropic_passthrough).toEqual({ enabled: true });
  });

  it('round-trips forwarding the caller credential, only while pass-through is on', () => {
    const forwarding: IdeConfigLike = {
      ...sourceConfig,
      pipe_type: {
        ...sourceConfig.pipe_type,
        config: {
          ...sourceConfig.pipe_type!.config,
          anthropic_passthrough: { enabled: true, forward_caller_credential: true },
        },
      },
    };
    const nodes = nodesFromIde(forwarding, routing);
    expect(dispatchConfig(nodes).anthropic_passthrough).toEqual({
      enabled: true,
      forward_caller_credential: true,
    });

    const passthroughOff = nodes.map(n =>
      n.id === 'ide-catalog' ? { ...n, config: { ...n.config, anthropic_passthrough: false } } : n
    );
    expect(dispatchConfig(passthroughOff).anthropic_passthrough).toBeUndefined();
  });

  it('round-trips project attribution and saves a required project only with it', () => {
    const projects: IdeConfigLike = {
      ...sourceConfig,
      pipe_type: {
        ...sourceConfig.pipe_type,
        config: {
          ...sourceConfig.pipe_type!.config,
          project_attribution: { enabled: true, required: true },
        },
      },
    };
    const nodes = nodesFromIde(projects, routing);
    expect(dispatchConfig(nodes).project_attribution).toEqual({ enabled: true, required: true });

    const optional = nodes.map(n =>
      n.id === 'ide-catalog' ? { ...n, config: { ...n.config, project_required: false } } : n
    );
    expect(dispatchConfig(optional).project_attribution).toEqual({ enabled: true });

    const off = nodes.map(n =>
      n.id === 'ide-catalog' ? { ...n, config: { ...n.config, project_attribution: false } } : n
    );
    expect(dispatchConfig(off).project_attribution).toBeUndefined();
    expect(dispatchConfig(nodesFromIde(sourceConfig, routing)).project_attribution).toBeUndefined();
  });

  it('drops a stored required project when project attribution is not enabled', () => {
    const stored = (project_attribution: { enabled?: boolean; required?: boolean }) =>
      nodesFromIde(
        {
          ...sourceConfig,
          pipe_type: {
            ...sourceConfig.pipe_type,
            config: { ...sourceConfig.pipe_type!.config, project_attribution },
          },
        },
        routing
      );

    expect(
      dispatchConfig(stored({ enabled: false, required: true })).project_attribution
    ).toBeUndefined();
    expect(dispatchConfig(stored({ required: true })).project_attribution).toBeUndefined();
  });

  it('round-trips personal keys and omits them while off', () => {
    const personalKeys = {
      enabled: true,
      sign_in: {
        jwt_verification_strategy_id: 'entra-strategy',
        audiences: ['api://agent-stream', 'api://other'],
      },
      identity_claim: 'preferred_username',
      lifetime_days: 14,
    };
    const issuing: IdeConfigLike = {
      ...sourceConfig,
      pipe_type: {
        ...sourceConfig.pipe_type,
        config: { ...sourceConfig.pipe_type!.config, personal_keys: personalKeys },
      },
    };
    const nodes = nodesFromIde(issuing, routing);
    expect(dispatchConfig(nodes).personal_keys).toEqual(personalKeys);

    const off = nodes.map(n =>
      n.id === 'ide-source' ? { ...n, config: { ...n.config, personal_keys: false } } : n
    );
    expect(dispatchConfig(off).personal_keys).toBeUndefined();
    expect(dispatchConfig(nodesFromIde(sourceConfig, routing)).personal_keys).toBeUndefined();
  });

  it('keeps the stored sign-in token header and scheme while the panel edits the audiences', () => {
    const issuing: IdeConfigLike = {
      ...sourceConfig,
      pipe_type: {
        ...sourceConfig.pipe_type,
        config: {
          ...sourceConfig.pipe_type!.config,
          personal_keys: {
            enabled: true,
            sign_in: {
              jwt_verification_strategy_id: 'entra-strategy',
              audiences: ['api://agent-stream'],
              token_header: 'X-Sign-In',
              token_scheme: '',
            },
            identity_claim: 'email',
            lifetime_days: 30,
          },
        },
      },
    };
    const edited = nodesFromIde(issuing, routing).map(n =>
      n.id === 'ide-source'
        ? {
            ...n,
            config: { ...n.config, personal_keys_audiences: 'api://agent-stream, api://new' },
          }
        : n
    );

    expect(dispatchConfig(edited).personal_keys).toEqual({
      enabled: true,
      sign_in: {
        jwt_verification_strategy_id: 'entra-strategy',
        audiences: ['api://agent-stream', 'api://new'],
        token_header: 'X-Sign-In',
        token_scheme: '',
      },
      identity_claim: 'email',
      lifetime_days: 30,
    });
  });

  it('omits source_auth when no caller-context node is present', () => {
    const nodes = nodesFromIde(sourceConfig, routing);
    const payload = composeIdePayload({
      id: 'surf-1',
      nodes,
      surfaceSize: null,
      view: null,
      name: 'Palette',
      description: 'central catalogue',
      enabled: true,
      integrations: [],
      createdAt: '2026-07-20T00:00:00.000Z',
    });
    expect(payload.source_auth).toBeUndefined();
  });
});
