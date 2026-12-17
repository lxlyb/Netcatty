import assert from 'node:assert/strict';
import test from 'node:test';

import { PROVIDER_PRESETS, type AIProviderId } from '../infrastructure/ai/types.ts';
import {
  PROVIDER_CATALOG,
  PROVIDER_CATALOG_BY_ID,
  PROVIDER_CATALOG_CATEGORY_ORDER,
  countProviderCatalogByTab,
  extractProviderDomain,
  filterProviderCatalog,
  groupProviderCatalog,
} from './aiProviderCatalog.ts';

test('PROVIDER_CATALOG covers every AIProviderId exactly once', () => {
  const presetIds = (Object.keys(PROVIDER_PRESETS) as AIProviderId[]).sort();
  const catalogIds = PROVIDER_CATALOG.map((entry) => entry.providerId).sort();
  assert.deepEqual(catalogIds, presetIds);
  assert.equal(new Set(catalogIds).size, catalogIds.length);
});

test('official section leads the grouped catalog in category order', () => {
  const sections = groupProviderCatalog(PROVIDER_CATALOG);
  assert.equal(sections[0]?.category, 'official');
  assert.deepEqual(
    sections.map((section) => section.category),
    [...PROVIDER_CATALOG_CATEGORY_ORDER],
  );
  assert.equal(PROVIDER_CATALOG_BY_ID.openai.domain, 'api.openai.com');
  assert.equal(PROVIDER_CATALOG_BY_ID.anthropic.domain, 'api.anthropic.com');
});

test('filterProviderCatalog matches by alias, domain, localized name, and multi-token query', () => {
  const byAlias = filterProviderCatalog(PROVIDER_CATALOG, 'tongyi', PROVIDER_PRESETS);
  assert.deepEqual(byAlias.map((e) => e.providerId), ['qwen']);

  const byDomain = filterProviderCatalog(PROVIDER_CATALOG, 'api.deepseek.com', PROVIDER_PRESETS);
  assert.deepEqual(byDomain.map((e) => e.providerId), ['deepseek']);

  const byLocalized = filterProviderCatalog(
    PROVIDER_CATALOG,
    '自定义',
    PROVIDER_PRESETS,
    (entry) => ({
      displayName: entry.providerId === 'custom' ? '自定义' : PROVIDER_PRESETS[entry.providerId].name,
    }),
  );
  assert.deepEqual(byLocalized.map((e) => e.providerId), ['custom']);

  const multiToken = filterProviderCatalog(PROVIDER_CATALOG, 'anthropic claude', PROVIDER_PRESETS);
  assert.deepEqual(multiToken.map((e) => e.providerId), ['anthropic']);
});

test('countProviderCatalogByTab returns accurate per-category and total counts', () => {
  const counts = countProviderCatalogByTab(PROVIDER_CATALOG);
  assert.equal(counts.all, PROVIDER_CATALOG.length);
  assert.equal(counts.official, 3);
  assert.equal(counts.gateway, 2);
  assert.equal(counts.cn, 6);
  assert.equal(counts.local_custom, 2);
});

test('extractProviderDomain preserves non-default port for local hosts', () => {
  assert.equal(extractProviderDomain('http://localhost:11434/v1'), 'localhost:11434');
  assert.equal(extractProviderDomain('https://api.openai.com/v1'), 'api.openai.com');
  assert.equal(extractProviderDomain(''), '');
});
