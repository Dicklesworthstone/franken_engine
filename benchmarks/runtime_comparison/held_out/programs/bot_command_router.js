'use strict';

// Chat bot command router: async middleware, argument parsing with quotes and
// flags, permissions, cooldowns, and a small key-value store behind promises.

class BotError extends Error {
  constructor(message, { reply = message } = {}) {
    super(message);
    this.reply = reply;
  }
  get code() {
    return this.constructor.name;
  }
}
class UsageError extends BotError {}
class PermissionError extends BotError {
  constructor(role) {
    super(`requires ${role}`, { reply: `Sorry, only a ${role} can do that.` });
  }
}
class CooldownError extends BotError {}

function parseArguments(input) {
  const args = [];
  const flags = {};
  for (const [, flag, value, quoted, bare] of input.matchAll(/--([a-z]+)(?:=(\S+))?|"([^"]*)"|(\S+)/g)) {
    if (flag) flags[flag] = value ?? true;
    else args.push(quoted ?? bare);
  }
  return { args, flags };
}

const compose = (middleware) => (context) => {
  const dispatch = async (index) => {
    const layer = middleware[index];
    if (layer) await layer(context, () => dispatch(index + 1));
  };
  return dispatch(0);
};

class Store {
  #data = new Map();
  reads = 0;
  async get(key, fallback) {
    this.reads++;
    return this.#data.get(key) ?? fallback;
  }
  async update(key, fallback, change) {
    const value = change(await this.get(key, fallback));
    this.#data.set(key, value);
    return value;
  }
  *scan(prefix) {
    for (const [key, value] of this.#data) if (key.startsWith(prefix)) yield [key.slice(prefix.length), value];
  }
}

const store = new Store();
const commands = new Map();
const command = (name, options, run) => {
  for (const alias of [name, ...(options.aliases ?? [])]) commands.set(alias, { name, ...options, run });
};

command('karma', { usage: '<user> [amount]' }, async ({ args: [user, amount = '1'], author }) => {
  if (!user) throw new UsageError('karma needs a user');
  if (user === author.name) return 'Nice try.';
  const total = await store.update(`karma:${user}`, 0, (n) => n + Number(amount));
  return `${user} now has ${total}`;
});
command('remember', { aliases: ['note'], usage: '<key> <text>' }, async ({ args: [key, ...rest], flags }) => {
  if (rest.length === 0) throw new UsageError('remember needs some text');
  const notes = await store.update(`note:${key}`, [], (list) => (flags.replace ? [rest.join(' ')] : [...list, rest.join(' ')].slice(-5)));
  return `${key} has ${notes.length} note(s)`;
});
command('recall', { usage: '<key>' }, async ({ args: [key] }) => {
  const notes = await store.get(`note:${key}`, []);
  return notes.map((text, i) => `${i + 1}. ${text}`).join('\n') || 'Nothing found.';
});
command('top', { cooldown: 25 }, async ({ flags: { limit = 3 } }) => {
  const ranked = [...store.scan('karma:')].sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1));
  return ranked.slice(0, Number(limit)).map(([user, n]) => `${user}(${n})`).join(', ');
});
command('purge', { role: 'admin', aliases: ['wipe'] }, async ({ args }) => {
  const results = await Promise.all(args.map((key) => store.update(`note:${key}`, [], () => [])));
  return `Purged ${results.length}`;
});

const counts = {};
const lastUsed = new Map();
const handle = compose([
  async (context, next) => {
    try {
      await next();
    } catch (error) {
      if (!(error instanceof BotError)) throw error;
      counts[error.code] = (counts[error.code] ?? 0) + 1;
      context.reply = error.reply;
    }
  },
  async (context, next) => {
    const match = /^!(\w+)\s*(.*)$/s.exec(context.text);
    if (!match) return;
    context.command = commands.get(match[1].toLowerCase());
    if (!context.command) throw new BotError(`No such command: ${match[1]}`);
    Object.assign(context, parseArguments(match[2]));
    await next();
  },
  async ({ command: { name, role, cooldown }, author, tick }, next) => {
    if (role && !author.roles?.includes(role)) throw new PermissionError(role);
    const key = `${name}/${author.name}`;
    const waited = tick - (lastUsed.get(key) ?? -Infinity);
    if (cooldown && waited < cooldown) throw new CooldownError('cooling down', { reply: `Wait ${cooldown - waited} more.` });
    lastUsed.set(key, tick);
    await next();
  },
  async (context) => {
    context.reply = await context.command.run(context);
    counts[context.command.name] = (counts[context.command.name] ?? 0) + 1;
  },
]);

let seed = 555;
const random = (limit) => (seed = (seed * 48271) % 2147483647) % limit;
const people = ['ada', 'brook', 'chen', 'dara', 'eli', 'fay'].map((name, i) => ({ name, ...(i % 3 === 0 && { roles: ['admin', 'user'] }) }));
const someone = () => people[random(people.length)];
const topics = ['deploy', 'lunch', 'release', 'wifi'];
const topic = () => topics[random(topics.length)];
const messages = [
  () => `!karma ${someone().name} ${random(5) + 1}`, () => `!Karma ${someone().name}`, () => `!remember ${topic()} "step ${random(90)}, then" check --urgent`,
  () => `!note ${topic()} "only ${random(50)}" --replace`, () => `!recall ${topic()}`, () => `!top --limit=${1 + random(4)}`,
  () => `!purge ${topic()} ${topic()}`, () => `!dance ${random(9)}`, () => 'just chatting', () => `!note ${topic()}`,
];

async function main() {
  let transcript = 0;
  let replies = 0;
  let last;
  for (let tick = 0; tick < 800; tick++) {
    const burst = Array.from({ length: 1 + random(3) }, () => ({ text: messages[random(messages.length)](), author: someone(), tick }));
    await Promise.all(burst.map(handle));
    for (const { reply } of burst) {
      if (reply === undefined) continue;
      replies++;
      for (let i = 0; i < reply.length; i++) transcript = (Math.imul(transcript, 31) + reply.charCodeAt(i)) | 0;
      last = reply;
    }
  }
  console.log(`replies=${replies} transcript=${transcript} reads=${store.reads}`);
  console.log(JSON.stringify(counts));
  console.log([...store.scan('karma:')].map(([user, n]) => `${user}=${n}`).join(' '));
  console.log(last);
}

main();
