/**
 * Mediator Access Tests
 *
 * Agent Stream has no mediator in the test environment, so these specs answer
 * the connection point and gateway routes in the browser and exercise how the
 * dashboard reacts: the Mediator Access step appears only after a refusal, the
 * Connections page offers Continue for a paused pairing, `?resume=` shows the
 * same DIDs again, and the DID method defaults to Peer on a local gateway.
 */

import type {Page, Route} from '@playwright/test';
import {expect, test} from '../helpers/fixtures';

const BASE_URL = process.env.AS_BASE_URL || 'http://localhost:8080';

const MEDIATOR = {
    id: 'med-1',
    name: 'Test Mediator',
    did: 'did:web:mediator.example',
    description: '',
    status: 'active',
    endpoint_is_local: false,
};

const SELF_GATEWAY = {
    id: 'self-1',
    name: 'This Stream',
    description: '',
    did: 'did:web:stream.example',
    gateway_type: 'self',
    status: 'active',
    created_at: '2026-12-01T00:00:00Z',
    updated_at: '2026-12-01T00:00:00Z',
};

const CP_DID = 'did:peer:2.test-connection-point';
const PERMANENT_DID = 'did:peer:2.test-permanent';

const ACCESS = {
    mediator_did: 'did:web:mediator.example',
    mediator_name: 'Test Mediator',
    dids: [
        {role: 'connection_point', did: CP_DID, mediator_did: 'did:web:mediator.example'},
        {role: 'permanent', did: PERMANENT_DID, mediator_did: 'did:web:mediator.example'},
    ],
    expires_at: '2999-12-11T10:00:00Z',
};

const connectionPoint = (overrides: Record<string, unknown> = {}) => ({
    id: 'cp-1',
    gateway_id: SELF_GATEWAY.id,
    mediator_id: MEDIATOR.id,
    name: 'Paused point',
    description: '',
    oob_url: '',
    use_count: 0,
    created_at: '2026-12-01T00:00:00Z',
    expires_at: '2999-12-11T10:00:00Z',
    did_method: 'peer',
    awaiting_mediator_access: true,
    ...overrides,
});

const PUBLIC_HOST = {
    did_host: 'stream.example',
    did_host_is_local: false,
    did_host_is_loopback: false,
    did_web_unresolvable: false,
    recommended: 'web',
};

const LOOPBACK_HOST = {
    did_host: '127.0.0.1:8183',
    did_host_is_local: true,
    did_host_is_loopback: true,
    did_web_unresolvable: false,
    recommended: 'peer',
};

const REFUSAL = {
    code: 'mediator_access_refused',
    role: 'permanent',
    did: PERMANENT_DID,
    mediator_did: 'did:web:mediator.example',
    message: 'The mediator still refuses this DID. Ask its administrator to add it, then continue.',
};

type Answer = {status?: number; body: unknown} | undefined;
type Answers = Record<string, (body: unknown) => Answer>;

const json = (route: Route, status: number, body: unknown) =>
    route.fulfill({status, contentType: 'application/json', body: JSON.stringify(body)});

/** Answers the routes in `answers` (keyed `METHOD /path` under /api/v1) and leaves every other request alone. */
async function answerApi(page: Page, answers: Answers) {
    await page.route(/\/api\/v1\//, route => {
        const request = route.request();
        const path = new URL(request.url()).pathname.replace(/^.*\/api\/v1/, '');
        const answer = answers[`${request.method()} ${path}`];
        if (!answer) return route.fallback();
        const result = answer(request.postDataJSON?.() ?? null);
        if (!result) return route.fallback();
        return json(route, result.status ?? 200, result.body);
    });
}

const wizardApi = (continueAnswer: () => Answer, didMethods: unknown = PUBLIC_HOST): Answers => ({
    'GET /mediators/compatible': () => ({body: [MEDIATOR]}),
    'GET /gateways': () => ({body: [SELF_GATEWAY]}),
    'GET /connection-points/did-methods': () => ({body: didMethods}),
    'GET /integrations': () => ({body: []}),
    'POST /connection-points': () => ({
        body: {connection_point: connectionPoint(), mediator_access: ACCESS},
    }),
    'POST /connection-points/cp-1/continue': continueAnswer,
});

async function reachDetails(page: Page) {
    await page.goto(`${BASE_URL}/gateways/publish`);
    await expect(page.getByTestId('page-gateway-publish')).toBeVisible();
    await page.locator('#mediator-select').selectOption('med-1');
    await page.getByTestId('wizard-next').click();
}

async function fillDetailsAndCreate(page: Page) {
    await page.locator('#name').fill('Paused point');
    await page.getByTestId('wizard-next').click();
    await page.getByTestId('wizard-submit').click();
}

test.describe('Create Connection Point', () => {
    test('shows the Mediator Access step, without a refusal message, after a refused Continue', async ({page}) => {
        await answerApi(page, wizardApi(() => ({status: 409, body: REFUSAL})));

        await reachDetails(page);
        await fillDetailsAndCreate(page);

        await expect(page.getByTestId('wizard-step-mediator-access')).toBeVisible();
        await expect(page.getByTestId('mediator-access-did-connection_point')).toContainText('Connection Point DID');
        await expect(page.getByTestId('mediator-access-did-permanent')).toContainText(
            'Permanent DID for the paired gateway',
        );
        await expect(page.getByTestId('mediator-access-refused')).toHaveCount(0);

        await page.getByTestId('mediator-access-continue-button').click();

        await expect(page.getByTestId('mediator-access-refused')).toContainText('still refuses');
    });

    test('never shows the step when the mediator admits the DIDs', async ({page}) => {
        await answerApi(
            page,
            wizardApi(() => ({
                body: {connection_point: connectionPoint({awaiting_mediator_access: false, oob_url: 'https://stream.example/oob'})},
            })),
        );

        await reachDetails(page);
        await fillDetailsAndCreate(page);

        await expect(page.getByText('Connection Point Created Successfully!')).toBeVisible();
        await expect(page.getByTestId('wizard-step-mediator-access')).toHaveCount(0);
    });

    test('selects Peer and disables Web and WebVH, with the reason, for a hosted mediator on a loopback gateway', async ({page}) => {
        await answerApi(page, wizardApi(() => undefined, LOOPBACK_HOST));

        await reachDetails(page);

        const method = page.getByTestId('connection-point-did-method-select');
        await expect(method).toHaveValue('peer');
        await expect(method.locator('option[value="web"]')).toBeDisabled();
        await expect(method.locator('option[value="webvh"]')).toBeDisabled();
        await expect(page.getByTestId('did-method-local-host-reason')).toContainText(
            "so a mediator on another machine can't fetch a did:web or did:webvh from it",
        );
    });

    test('resume shows the same DIDs again, without calling Continue', async ({page}) => {
        let continued = false;
        await answerApi(page, {
            'GET /connection-points/cp-1': () => ({body: connectionPoint()}),
            'GET /connection-points/cp-1/mediator-access': () => ({body: ACCESS}),
            'POST /connection-points/cp-1/continue': () => {
                continued = true;
                return undefined;
            },
        });

        await page.goto(`${BASE_URL}/gateways/publish?resume=cp-1`);

        await expect(page.getByTestId('wizard-step-mediator-access')).toBeVisible();
        await expect(page.getByTestId('mediator-access-did-connection_point')).toContainText('did:peer:2.test-connection-point');
        await expect(page.getByTestId('mediator-access-did-permanent')).toContainText('did:peer:2.test-permanent');
        expect(continued).toBe(false);
    });
});

test.describe('Connections', () => {
    test('shows a paused connection point and gateway as waiting, each with Continue', async ({page}) => {
        await answerApi(page, {
            'GET /gateways': () => ({
                body: [
                    SELF_GATEWAY,
                    {
                        ...SELF_GATEWAY,
                        id: 'gw-1',
                        name: 'Paused peer',
                        gateway_type: 'remote',
                        status: 'awaiting-mediator-access',
                    },
                ],
            }),
            'GET /connection-points': () => ({body: [connectionPoint()]}),
            'GET /mediators': () => ({body: [MEDIATOR]}),
        });

        await page.goto(`${BASE_URL}/connections?tab=gateways`);

        const gatewayRow = page.getByRole('row', {name: /Paused peer/});
        await expect(gatewayRow).toContainText('Waiting for mediator access');
        const pointRow = page.getByRole('row', {name: /Paused point/});
        await expect(pointRow).toContainText('Waiting for mediator access');

        await pointRow.getByRole('button', {name: 'Continue connection point Paused point'}).click();
        await expect(page).toHaveURL(/\/gateways\/publish\?resume=cp-1$/);
    });

    test('shows an expired paused connection point as EXPIRED, with no Continue', async ({page}) => {
        await answerApi(page, {
            'GET /gateways': () => ({body: [SELF_GATEWAY]}),
            'GET /connection-points': () => ({
                body: [connectionPoint({name: 'Old point', expires_at: '2020-01-01T00:00:00Z'})],
            }),
            'GET /mediators': () => ({body: [MEDIATOR]}),
        });

        await page.goto(`${BASE_URL}/connections?tab=gateways`);

        const row = page.getByRole('row', {name: /Old point/});
        await expect(row).toContainText('EXPIRED');
        await expect(row.getByRole('button', {name: /Continue connection point/})).toHaveCount(0);
    });
});
