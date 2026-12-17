import {
  getIdentityResultSiteName,
  isIdentityResultFound,
  type IdentitySearchResultItem,
} from './identitySearch';

export type IdentityClusterCategory =
  | 'developer'
  | 'gaming'
  | 'social'
  | 'forum'
  | 'creative'
  | 'professional'
  | 'crypto'
  | 'media';

export type IdentityLinkageLabel = 'STRONG' | 'MODERATE' | 'WEAK';

export interface CorrelationAvatarGroup {
  hash: string;
  sites: string[];
}

export interface IdentityCorrelationResult {
  clusters: Partial<Record<IdentityClusterCategory, number>>;
  avatarGroups: CorrelationAvatarGroup[];
  weightedFound: number;
  linkageScore: number;
  linkageLabel: IdentityLinkageLabel;
  extractedProfileCount?: number;
}

const UNIQUE_HANDLE_SITES = new Set<string>([
  'github',
  'x',
  'twitter',
  'twitter/x',
  'instagram',
  'reddit',
  'tiktok',
  'telegram',
  'youtube',
]);

const SEMI_UNIQUE_SITES = new Set<string>([
  'steam',
  'steam community (user)',
  'behance',
  'devto',
  'dev.to',
  'dev community',
  'stackoverflow',
  'stack overflow',
  'medium',
  'codeforces',
  'lichess',
  'gravatar',
]);

const SITE_CATEGORY_MAP: Readonly<Record<string, IdentityClusterCategory>> =
  Object.freeze({
    // Developer
    github: 'developer',
    gitlab: 'developer',
    bitbucket: 'developer',
    gitea: 'developer',
    gitee: 'developer',
    codeberg: 'developer',
    'gnome vcs': 'developer',
    sourceforge: 'developer',
    'notabug.org': 'developer',
    launchpad: 'developer',
    npm: 'developer',
    pypi: 'developer',
    rubygems: 'developer',
    packagist: 'developer',
    ctan: 'developer',
    gradle: 'developer',
    'docker hub': 'developer',
    'dev community': 'developer',
    devto: 'developer',
    'dev.to': 'developer',
    devrant: 'developer',
    hashnode: 'developer',
    'programming.dev': 'developer',
    stackoverflow: 'developer',
    'stack overflow': 'developer',
    codeforces: 'developer',
    codewars: 'developer',
    codechef: 'developer',
    codecademy: 'developer',
    codepen: 'developer',
    codesandbox: 'developer',
    'code snippet wiki': 'developer',
    'coders rank': 'developer',
    coderwall: 'developer',
    codolio: 'developer',
    cplusplus: 'developer',
    cssbattle: 'developer',
    atcoder: 'developer',
    vjudge: 'developer',
    dmoj: 'developer',
    leetcode: 'developer',
    hackerrank: 'developer',
    hackerearth: 'developer',
    hackernews: 'developer',
    hackerone: 'developer',
    hackthebox: 'developer',
    'hackenproof (hackers)': 'developer',
    hackaday: 'developer',
    hackmd: 'developer',
    hackster: 'developer',
    bugcrowd: 'developer',
    intigriti: 'developer',
    pentesterlab: 'developer',
    tryhackme: 'developer',
    cyberdefenders: 'developer',
    virustotal: 'developer',
    hudsonrock: 'developer',
    kaggle: 'developer',
    'hugging face': 'developer',
    'replit.com': 'developer',
    replit: 'developer',
    wakatime: 'developer',
    keybase: 'developer',
    asciinema: 'developer',
    observablehq: 'developer',
    'open collective': 'developer',
    opensource: 'developer',
    openstreetmap: 'developer',
    pastebin: 'developer',
    geeksforgeeks: 'developer',
    freecodecamp: 'developer',
    topcoder: 'developer',
    'apple developer': 'developer',
    'aws skills profile': 'developer',
    'google play': 'developer',
    playstore: 'developer',
    wordpressorg: 'developer',
    weblate: 'developer',
    'jellyfin weblate': 'developer',
    crowdin: 'developer',
    ifttt: 'developer',
    laracast: 'developer',
    velog: 'developer',
    habr: 'developer',
    toster: 'developer',
    'prog.hu': 'developer',
    phpru: 'developer',
    opennet: 'developer',
    'linuxfr.org': 'developer',
    lor: 'developer',
    scratch: 'developer',
    platzi: 'developer',
    gravatar: 'developer',
    holopin: 'developer',

    // Gaming
    steam: 'gaming',
    'steam community (user)': 'gaming',
    'steam community (group)': 'gaming',
    chess: 'gaming',
    lichess: 'gaming',
    pychess: 'gaming',
    playstrategy: 'gaming',
    'blitz tactics': 'gaming',
    boardgamegeek: 'gaming',
    twitch: 'gaming',
    kick: 'gaming',
    trovo: 'gaming',
    minecraft: 'gaming',
    roblox: 'gaming',
    'itch.io': 'gaming',
    'opengameart': 'gaming',
    'osu!': 'gaming',
    'tetr.io': 'gaming',
    'speedrun.com': 'gaming',
    'splits.io': 'gaming',
    fortnitetracker: 'gaming',
    'xbox gamertag': 'gaming',
    'psnprofiles.com': 'gaming',
    exophase: 'gaming',
    gamespot: 'gaming',
    gamefaqs: 'gaming',
    'giant bomb': 'gaming',
    pcgamer: 'gaming',
    nintendolife: 'gaming',
    kongregate: 'gaming',
    newgrounds: 'gaming',
    'ninja kiwi': 'gaming',
    'pokemon showdown': 'gaming',
    runescape: 'gaming',
    realmeye: 'gaming',
    'star citizen': 'gaming',
    'warframe market': 'gaming',
    wowhead: 'gaming',
    'addons.wago.io': 'gaming',
    curseforge: 'gaming',
    polymart: 'gaming',
    vlr: 'gaming',
    monkeytype: 'gaming',
    nitrotype: 'gaming',
    typeracer: 'gaming',
    sporcle: 'gaming',
    gaiaonline: 'gaming',
    'nationstates nation': 'gaming',
    'nationstates region': 'gaming',
    igromania: 'gaming',
    jeuxvideo: 'gaming',

    // Social
    twitter: 'social',
    x: 'social',
    'twitter/x': 'social',
    instagram: 'social',
    facebook: 'social',
    threads: 'social',
    reddit: 'social',
    tiktok: 'social',
    telegram: 'social',
    bluesky: 'social',
    snapchat: 'social',
    pinterest: 'social',
    clubhouse: 'social',
    discord: 'social',
    'discord.bio': 'social',
    signal: 'social',
    kik: 'social',
    vk: 'social',
    tumblr: 'social',
    plurk: 'social',
    spacehey: 'social',
    myspace: 'social',
    'mastodon.social': 'social',
    'mastodon.cloud': 'social',
    'mastodon.xyz': 'social',
    'mstdn.social': 'social',
    'mstdn.io': 'social',
    'chaos.social': 'social',
    'social.tchncs.de': 'social',
    fosstodon: 'social',
    mamot: 'social',
    'pixelfed.social': 'social',
    vero: 'social',
    minds: 'social',
    clapper: 'social',
    'tellonym.me': 'social',
    'pronouns.page': 'social',
    'status cafe': 'social',
    'omg.lol': 'social',
    linktree: 'social',
    allmylinks: 'social',
    carrd: 'social',
    'f3.cool': 'social',
    interpals: 'social',
    couchsurfing: 'social',
    strava: 'social',
    untappd: 'social',
    polarsteps: 'social',

    // Forum
    'apple discussions': 'forum',
    'arduino forum': 'forum',
    'ask fedora': 'forum',
    'bitwarden forum': 'forum',
    bravecommunity: 'forum',
    'breachsta.rs forum': 'forum',
    'caddy community': 'forum',
    'car talk community': 'forum',
    'cfx.re forum': 'forum',
    'choice community': 'forum',
    cloudflarecommunity: 'forum',
    'cracked forum': 'forum',
    'cryptomator forum': 'forum',
    'discuss.elastic.co': 'forum',
    'diskusjon.no': 'forum',
    disqus: 'forum',
    'eintracht frankfurt forum': 'forum',
    'envato forum': 'forum',
    'forum ophilia': 'forum',
    forum_guns: 'forum',
    gutefrage: 'forum',
    autofrage: 'forum',
    finanzfrage: 'forum',
    gesundheitsfrage: 'forum',
    motorradfrage: 'forum',
    reisefrage: 'forum',
    sportlerfrage: 'forum',
    hackersploit: 'forum',
    'icons8 community': 'forum',
    'ionic forum': 'forum',
    'joplin forum': 'forum',
    'jupyter community forum': 'forum',
    kaskus: 'forum',
    kvinneguiden: 'forum',
    lemmyworld: 'forum',
    lesswrong: 'forum',
    lobsters: 'forum',
    'mmorpg forum': 'forum',
    'n8n community': 'forum',
    'nairaland.com': 'forum',
    'nextcloud forum': 'forum',
    nicommunityforum: 'forum',
    'nothing community': 'forum',
    ourdjtalk: 'forum',
    'python.org discussions': 'forum',
    'rclone forum': 'forum',
    'ruby forums': 'forum',
    seoforum: 'forum',
    slashdot: 'forum',
    soylentnews: 'forum',
    sublimeforum: 'forum',
    'terraria forums': 'forum',
    tweakers: 'forum',
    'valorant forums': 'forum',
    'warrior forum': 'forum',
    'wicg forum': 'forum',
    wolframalphaforum: 'forum',
    digitalspy: 'forum',
    hubski: 'forum',
    pikabu: 'forum',
    wykop: 'forum',
    dcinside: 'forum',

    // Creative
    behance: 'creative',
    dribbble: 'creative',
    artstation: 'creative',
    deviantart: 'creative',
    unsplash: 'creative',
    flickr: 'creative',
    vsco: 'creative',
    eyeem: 'creative',
    smugmug: 'creative',
    blipfoto: 'creative',
    exposure: 'creative',
    youpic: 'creative',
    sketchfab: 'creative',
    cgtrader: 'creative',
    cults3d: 'creative',
    myminifactory: 'creative',
    lottiefiles: 'creative',
    colourlovers: 'creative',
    carbonmade: 'creative',
    coroflot: 'creative',
    crevado: 'creative',
    bandcamp: 'creative',
    soundcloud: 'creative',
    audiojungle: 'creative',
    airbit: 'creative',
    freesound: 'creative',
    musescore: 'creative',
    reverbnation: 'creative',
    splice: 'creative',
    traktrain: 'creative',
    promodj: 'creative',
    'ultimate-guitar': 'creative',
    themeforest: 'creative',
    redbubble: 'creative',
    booth: 'creative',
    furaffinity: 'creative',
    '2dimensions': 'creative',
    instructables: 'creative',

    // Professional
    linkedin: 'professional',
    'about.me': 'professional',
    'academia.edu': 'professional',
    researchgate: 'professional',
    'harvard scholar': 'professional',
    producthunt: 'professional',
    freelancer: 'professional',
    kwork: 'professional',
    fl: 'professional',
    credly: 'professional',
    'career.habr': 'professional',
    moikrug: 'professional',
    contently: 'professional',
    slideshare: 'professional',
    slides: 'professional',
    speakerdeck: 'professional',
    sessionize: 'professional',
    topmate: 'professional',
    slack: 'professional',
    trello: 'professional',
    gitbook: 'professional',
    gumroad: 'professional',
    patreon: 'professional',
    buymeacoffee: 'professional',
    kofi: 'professional',
    biggerpockets: 'professional',

    // Crypto
    coinvote: 'crypto',
    cryptohack: 'crypto',
    tradingview: 'crypto',
    rarible: 'crypto',
    polygon: 'crypto',
    cashapp: 'crypto',
    venmo: 'crypto',

    // Media
    youtube: 'media',
    vimeo: 'media',
    dailymotion: 'media',
    rumble: 'media',
    odysee: 'media',
    aparat: 'media',
    younow: 'media',
    periscope: 'media',
    soop: 'media',
    medium: 'media',
    substack: 'media',
    blogger: 'media',
    wordpress: 'media',
    livejournal: 'media',
    'write.as': 'media',
    listed: 'media',
    note: 'media',
    tistory: 'media',
    hubpages: 'media',
    spotify: 'media',
    mixcloud: 'media',
    'last.fm': 'media',
    yandexmusic: 'media',
    discogs: 'media',
    'rate your music': 'media',
    'genius (artists)': 'media',
    'genius (users)': 'media',
    smule: 'media',
    goodreads: 'media',
    librarything: 'media',
    bookcrossing: 'media',
    wattpad: 'media',
    'archive of our own': 'media',
    'archive.org': 'media',
    scribd: 'media',
    issuu: 'media',
    authorstream: 'media',
    letterboxd: 'media',
    themoviedb: 'media',
    trakt: 'media',
    myanimelist: 'media',
    anilist: 'media',
    aniworld: 'media',
    mydramalist: 'media',
    fandom: 'media',
    wikipedia: 'media',
    wikidot: 'media',
    namuwiki: 'media',
    imgur: 'media',
    giphy: 'media',
    tenor: 'media',
    '9gag': 'media',
    ifunny: 'media',
    buzzfeed: 'media',
    cnet: 'media',
    cracked: 'media',
    flipboard: 'media',
    instapaper: 'media',
  });

export function getSiteCollisionWeight(siteName: string): 1 | 2 | 3 {
  const norm = siteName.trim().toLowerCase();
  if (UNIQUE_HANDLE_SITES.has(norm)) return 3;
  if (SEMI_UNIQUE_SITES.has(norm)) return 2;
  return 1;
}

export function getSiteClusterCategory(
  siteName: string,
): IdentityClusterCategory | null {
  const norm = siteName.trim().toLowerCase();
  if (!norm) return null;

  const direct = SITE_CATEGORY_MAP[norm];
  if (direct) return direct;

  if (/\b(forum|forums|discussions|community|discourse)\b/i.test(norm)) {
    return 'forum';
  }
  if (/\b(code|dev|git|hack|cyber)\b/i.test(norm)) {
    return 'developer';
  }
  if (/\b(mastodon|mstdn|social)\b/i.test(norm)) {
    return 'social';
  }
  if (/\b(crypto|coin|token|defi)\b/i.test(norm)) {
    return 'crypto';
  }
  if (/\b(game|gaming|chess|craft)\b/i.test(norm)) {
    return 'gaming';
  }
  if (/\b(blog|wiki|music|video|tube|podcast)\b/i.test(norm)) {
    return 'media';
  }

  return null;
}

export function computeLinkageLabel(
  linkageScore: number,
): IdentityLinkageLabel {
  if (linkageScore >= 15) return 'STRONG';
  if (linkageScore >= 6) return 'MODERATE';
  return 'WEAK';
}

export function computeIdentityCorrelation(params: {
  results: readonly IdentitySearchResultItem[];
  avatarGroups?: readonly CorrelationAvatarGroup[];
  extractedProfileCount?: number;
}): IdentityCorrelationResult {
  const foundResults = params.results.filter(isIdentityResultFound);
  const avatarGroups: CorrelationAvatarGroup[] = (params.avatarGroups ?? [])
    .filter((g) => Array.isArray(g.sites) && g.sites.length >= 2)
    .map((g) => ({
      hash: g.hash,
      sites: [...g.sites],
    }));

  let weightedFound = 0;
  const rawCounts = new Map<IdentityClusterCategory, number>();

  for (const item of foundResults) {
    const siteName = getIdentityResultSiteName(item);
    weightedFound += getSiteCollisionWeight(siteName);

    const category = getSiteClusterCategory(siteName);
    if (category) {
      rawCounts.set(category, (rawCounts.get(category) ?? 0) + 1);
    }
  }

  const sortedClusterEntries = [...rawCounts.entries()].sort(
    (a, b) => b[1] - a[1] || a[0].localeCompare(b[0]),
  );

  const clusters: Partial<Record<IdentityClusterCategory, number>> = {};
  for (const [category, count] of sortedClusterEntries) {
    if (count > 0) {
      clusters[category] = count;
    }
  }

  // Double linkageScore when an avatarGroup links 2+ weighted sites
  const hasMultiSiteWeightedAvatarGroup = avatarGroups.some(
    (group) =>
      group.sites.filter((site) => getSiteCollisionWeight(site) >= 1).length >=
      2,
  );

  const linkageScore = hasMultiSiteWeightedAvatarGroup
    ? weightedFound * 2
    : weightedFound;

  const linkageLabel = computeLinkageLabel(linkageScore);

  return {
    clusters,
    avatarGroups,
    weightedFound,
    linkageScore,
    linkageLabel,
    ...(typeof params.extractedProfileCount === 'number'
      ? { extractedProfileCount: params.extractedProfileCount }
      : {}),
  };
}
