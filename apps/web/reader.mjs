// SPDX-License-Identifier: AGPL-3.0-only
import init, { open_space } from '/pkg/passband_web.js';

const byId = (id) => document.getElementById(id);
const [heading, context, tools, selectSort, search, query, status, feed, topicsNav] =
  ['heading', 'context', 'tools', 'sort', 'search', 'query', 'status', 'posts', 'topics'].map(byId);
const spacePattern = /^[a-f0-9]{64}$/;
const topicPattern = /^[a-f0-9]{32}$/;
const topicUrl = (space, topic) => `/s/${space}/t/${topic}`;
const postUrl = (node) => `/n/${node}`;
const boardUrl = (space) => `/s/${space}/board`;
const words = (text) => document.createTextNode(text);

function route(path) {
  const parts = path.split('/');
  if (parts[0] !== '') return null;
  if (parts.length === 3 && parts[1] === 'n' && spacePattern.test(parts[2])) return { node: parts[2] };
  if (parts[1] !== 's' || !spacePattern.test(parts[2])) return null;
  if (parts.length === 4 && parts[3] === 'board') return { space: parts[2] };
  if (parts.length === 5 && parts[3] === 't' && topicPattern.test(parts[4])) {
    return { space: parts[2], topic: parts[4] };
  }
  return null;
}

function el(tag, text, className) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function link(text, url, className) {
  const node = el('a', text, className);
  node.href = url;
  return node;
}

function rhythm(shape) {
  if (!shape?.some(Boolean)) return null;
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  svg.classList.add('rhythm');
  svg.setAttribute('viewBox', `0 0 ${shape.length} 16`);
  svg.setAttribute('role', 'img');
  svg.setAttribute('aria-label', 'Topic activity shape, reported by the Hub');
  const path = document.createElementNS(ns, 'path');
  const scale = Math.sqrt(Math.max(...shape));
  const skyline = shape.map((n, i) => `L${i},${16 - 15 * Math.sqrt(n) / scale}`).join(' ');
  path.setAttribute('d', `M0,16 ${skyline} L${shape.length},16 Z`);
  path.setAttribute('fill', 'currentColor');
  svg.append(path);
  return svg;
}

function fields(post, mode) {
  const box = el('div');
  if (post.purged) {
    box.append(el('p', 'Payload removed', 'byline'));
    return box;
  }
  const content = post.content;
  if (!content) return box;
  if (content.title) {
    const title = el('h2');
    title.append(link(content.title, postUrl(post.id)));
    box.append(title);
  }
  const body = mode ? content.body : content.summary || content.body;
  if (body) box.append(el('p', body, mode ? 'post-body' : 'excerpt'));
  if (content.tags.length) {
    const tags = el('ul', undefined, 'tags');
    tags.setAttribute('aria-label', 'Tags');
    for (const tag of content.tags) tags.append(el('li', tag));
    box.append(tags);
  }
  return box;
}

function labelDetails(labels) {
  const list = el('ul', undefined, 'label-details');
  list.setAttribute('aria-label', 'Verified moderation labels');
  for (const label of labels) {
    const item = el('li', `${label.code}${label.reason ? `: ${label.reason}` : ''}`);
    item.title = `Signed label by ${label.issuer}`;
    list.append(item);
  }
  return list;
}

function card(post, snapshot) {
  const article = el('article', undefined, snapshot.stream ? 'stream' : 'card');
  article.dataset.node = post.id;
  article.dataset.parents = post.parents.join(' ');
  article.dataset.moderation = post.moderation;
  article.id = `post-${post.id}`;
  if (snapshot.target === post.id) article.classList.add('target');
  if (post.moderation === 'visible') {
    article.append(fields(post, snapshot.stream));
  } else {
    // Wrapped content is not text, focusable UI, or exposed to assistive
    // technology until reveal. A Hide never arrives in this projection.
    const panel = el('div', undefined, 'moderated');
    panel.append(el('p', post.moderation === 'blur' ? 'Content blurred by a signed label' : 'Content collapsed by a signed label'));
    if (post.moderation === 'blur') {
      const mask = el('div', undefined, 'mask');
      mask.setAttribute('aria-hidden', 'true');
      panel.append(mask);
    }
    const button = el('button', post.moderation === 'blur' ? 'Reveal post' : 'Expand post');
    button.type = 'button';
    button.setAttribute('aria-expanded', 'false');
    const region = el('div');
    region.id = `content-${post.id}`;
    region.hidden = true;
    button.setAttribute('aria-controls', region.id);
    button.addEventListener('click', () => {
      const expanded = region.hidden;
      region.replaceChildren(...(expanded ? [fields(post, snapshot.stream)] : []));
      region.hidden = !expanded;
      button.textContent = expanded ? 'Hide post' : (post.moderation === 'blur' ? 'Reveal post' : 'Expand post');
      button.setAttribute('aria-expanded', String(expanded));
    });
    panel.append(button, region);
    article.append(panel);
  }
  const meta = el('p', undefined, 'byline');
  const author = el('code', post.author.slice(0, 12));
  author.title = `Principal ${post.author}`;
  const time = el('time', new Date(post.timestamp).toLocaleDateString());
  if (Number.isFinite(new Date(post.timestamp).valueOf())) time.dateTime = new Date(post.timestamp).toISOString();
  meta.append(el('span', 'Signed by ', 'signed'), author, words(' / '), time, words(' / '), link('Permalink', postUrl(post.id)));
  if (post.replies !== null) meta.append(words(` / ${post.replies} ${post.replies === 1 ? 'reply' : 'replies'} (Hub)`));
  article.append(meta);
  if (post.labels.length) article.append(labelDetails(post.labels));
  const topic = snapshot.topics.find((t) => t.id === post.topic);
  if (topic) {
    const line = el('div');
    line.append(link(`#${topic.slug}`, topicUrl(snapshot.space, topic.id), 'topic-link'));
    const shape = rhythm(topic.shape);
    if (shape) line.append(shape);
    article.append(line);
  }
  return article;
}

function refreshNavigation(snapshot) {
  const list = el('ul');
  if (snapshot.target || location.pathname !== boardUrl(snapshot.space)) {
    const item = el('li');
    item.append(link('Open public board', boardUrl(snapshot.space)));
    list.append(item);
  }
  for (const topic of snapshot.topics) {
    const item = el('li');
    item.append(link(`#${topic.slug}`, topicUrl(snapshot.space, topic.id)));
    const shape = rhythm(topic.shape);
    if (shape) item.append(shape);
    list.append(item);
  }
  topicsNav.replaceChildren(list);
  topicsNav.hidden = !list.childElementCount;
}

function showError(error) {
  feed.replaceChildren();
  topicsNav.hidden = true;
  context.textContent = 'Read-only';
  selectSort.disabled = query.disabled = true;
  status.textContent = error?.message === 'No public page at this link'
    ? 'No public page at this link.' : 'Could not verify or load this public view.';
  const retry = el('p');
  retry.append(link('Reload this page', location.pathname));
  feed.append(retry);
  // The verifier's refusal, for diagnosis. It names a check, never a secret.
  feed.dataset.reason = String(error?.message ?? error);
  feed.dataset.state = 'error';
}

async function start() {
  const current = route(location.pathname);
  if (!current) throw new Error('No public page at this link');
  heading.textContent = current.node ? 'Thread' : current.topic ? 'Public topic' : 'Public board';
  tools.hidden = Boolean(current.node);
  await init();
  const reader = open_space(current.space, current.topic);
  let snapshot;
  let refreshing = false;
  let queuedSort = false;
  let failed = false;
  let lastSuccess = 0;

  const append = (posts, model) => {
    const fragment = document.createDocumentFragment();
    for (const post of posts) fragment.append(card(post, model));
    feed.append(fragment);
  };
  const replace = (posts) => {
    feed.replaceChildren();
    append(posts, snapshot);
  };
  const showSearch = () => {
    if (!snapshot || failed || snapshot.target) return;
    const term = query.value.trim();
    const rows = term ? JSON.parse(reader.search(term)) : snapshot.posts;
    replace(rows);
    status.textContent = term ? `${rows.length} matches in loaded posts.` : (rows.length ? 'Verified posts' : 'No posts in this view.');
  };
  search.addEventListener('submit', (event) => { event.preventDefault(); showSearch(); });
  query.addEventListener('input', showSearch);

  const batch = (value) => {
    const [posts, topics] = JSON.parse(value);
    context.textContent = 'Public \u00b7 unencrypted';
    append(posts, { space: current.space, topics, stream: false });
  };
  const apply = (value, initial) => {
    const previous = snapshot;
    snapshot = JSON.parse(value);
    context.textContent = 'Public \u00b7 unencrypted';
    refreshNavigation(snapshot);
    // First paint already used these exact projected rows. Avoid replacing the
    // focused post or resetting its reveal state just because hydration ended.
    const same = previous && JSON.stringify(previous.posts) === JSON.stringify(snapshot.posts);
    const order = Array.from(feed.querySelectorAll('article'), (article) => article.dataset.node);
    const alreadyAppended = initial && order.length === snapshot.posts.length
      && order.every((id, i) => id === snapshot.posts[i].id);
    if (!same && !alreadyAppended) replace(snapshot.posts);
    if (query.value.trim()) showSearch();
    else if (snapshot.target_hidden) status.textContent = 'The linked post is hidden by a signed label.';
    else if (snapshot.partial) status.textContent = 'Verified history. Earlier context is not included.';
    else status.textContent = snapshot.posts.length ? 'Verified posts' : 'No posts in this view.';
    if (snapshot.target) {
      heading.textContent = 'Thread';
    } else {
      selectSort.disabled = snapshot.stream;
      query.disabled = false;
    }
    feed.dataset.verified = String(snapshot.verified);
    feed.dataset.policy = String(snapshot.policy_verified);
    feed.dataset.labelSchemes = snapshot.label_schemes.join(',');
    feed.dataset.state = 'ready';
    lastSuccess = performance.now();
  };
  const update = async () => {
    if (failed) return;
    if (refreshing) return;
    refreshing = true;
    try {
      do {
        queuedSort = false;
        const sort = selectSort.value;
        const next = current.node ? await reader.get_thread(current.node)
          : await reader.list_board_posts(sort, undefined);
        if (!queuedSort || selectSort.value === sort) {
          queuedSort = false;
          apply(next, false);
        }
      } while (queuedSort);
    } catch (error) {
      failed = true;
      showError(error);
    } finally {
      refreshing = false;
    }
  };
  if (current.node) apply(await reader.get_thread(current.node), true);
  else apply(await reader.list_board_posts('new', batch), true);
  selectSort.addEventListener('change', () => {
    if (refreshing) queuedSort = true;
    else void update();
  });
  // Refresh before the 60-second label TTL. Suspended tabs must revalidate on
  // return instead of treating old moderation as current until another tick.
  setInterval(update, 45_000);
  document.addEventListener('visibilitychange', () => {
    if (!document.hidden && performance.now() - lastSuccess >= 45_000) void update();
  });
}

start().catch(showError);
