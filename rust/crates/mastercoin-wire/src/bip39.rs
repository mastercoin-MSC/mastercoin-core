//! Zero-dependency BIP-39 English mnemonic codec (`std`-only) for Mastercoin.
//!
//! Shared across Desktop (macOS/Windows/Linux), Mobile (`mastercoin-mobile-ffi`),
//! and CLI wallets so every platform speaks the exact same 24-word (256-bit,
//! post-quantum 128-bit Grover margin) and 12-word (128-bit) recovery phrases.
//!
//! Wordlist SHA-256 (`bip-0039/english.txt`):
//! `2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda`

use crate::hash::sha256;

/// Canonical 2048-word BIP-39 English wordlist (alphabetically sorted for binary search).
pub const ENGLISH_WORDLIST: [&str; 2048] = [
    "abandon", "ability", "able", "about", "above", "absent", "absorb", "abstract",
    "absurd", "abuse", "access", "accident", "account", "accuse", "achieve", "acid",
    "acoustic", "acquire", "across", "act", "action", "actor", "actress", "actual",
    "adapt", "add", "addict", "address", "adjust", "admit", "adult", "advance",
    "advice", "aerobic", "affair", "afford", "afraid", "again", "age", "agent",
    "agree", "ahead", "aim", "air", "airport", "aisle", "alarm", "album",
    "alcohol", "alert", "alien", "all", "alley", "allow", "almost", "alone",
    "alpha", "already", "also", "alter", "always", "amateur", "amazing", "among",
    "amount", "amused", "analyst", "anchor", "ancient", "anger", "angle", "angry",
    "animal", "ankle", "announce", "annual", "another", "answer", "antenna", "antique",
    "anxiety", "any", "apart", "apology", "appear", "apple", "approve", "april",
    "arch", "arctic", "area", "arena", "argue", "arm", "armed", "armor",
    "army", "around", "arrange", "arrest", "arrive", "arrow", "art", "artefact",
    "artist", "artwork", "ask", "aspect", "assault", "asset", "assist", "assume",
    "asthma", "athlete", "atom", "attack", "attend", "attitude", "attract", "auction",
    "audit", "august", "aunt", "author", "auto", "autumn", "average", "avocado",
    "avoid", "awake", "aware", "away", "awesome", "awful", "awkward", "axis",
    "baby", "bachelor", "bacon", "badge", "bag", "balance", "balcony", "ball",
    "bamboo", "banana", "banner", "bar", "barely", "bargain", "barrel", "base",
    "basic", "basket", "battle", "beach", "bean", "beauty", "because", "become",
    "beef", "before", "begin", "behave", "behind", "believe", "below", "belt",
    "bench", "benefit", "best", "betray", "better", "between", "beyond", "bicycle",
    "bid", "bike", "bind", "biology", "bird", "birth", "bitter", "black",
    "blade", "blame", "blanket", "blast", "bleak", "bless", "blind", "blood",
    "blossom", "blouse", "blue", "blur", "blush", "board", "boat", "body",
    "boil", "bomb", "bone", "bonus", "book", "boost", "border", "boring",
    "borrow", "boss", "bottom", "bounce", "box", "boy", "bracket", "brain",
    "brand", "brass", "brave", "bread", "breeze", "brick", "bridge", "brief",
    "bright", "bring", "brisk", "broccoli", "broken", "bronze", "broom", "brother",
    "brown", "brush", "bubble", "buddy", "budget", "buffalo", "build", "bulb",
    "bulk", "bullet", "bundle", "bunker", "burden", "burger", "burst", "bus",
    "business", "busy", "butter", "buyer", "buzz", "cabbage", "cabin", "cable",
    "cactus", "cage", "cake", "call", "calm", "camera", "camp", "can",
    "canal", "cancel", "candy", "cannon", "canoe", "canvas", "canyon", "capable",
    "capital", "captain", "car", "carbon", "card", "cargo", "carpet", "carry",
    "cart", "case", "cash", "casino", "castle", "casual", "cat", "catalog",
    "catch", "category", "cattle", "caught", "cause", "caution", "cave", "ceiling",
    "celery", "cement", "census", "century", "cereal", "certain", "chair", "chalk",
    "champion", "change", "chaos", "chapter", "charge", "chase", "chat", "cheap",
    "check", "cheese", "chef", "cherry", "chest", "chicken", "chief", "child",
    "chimney", "choice", "choose", "chronic", "chuckle", "chunk", "churn", "cigar",
    "cinnamon", "circle", "citizen", "city", "civil", "claim", "clap", "clarify",
    "claw", "clay", "clean", "clerk", "clever", "click", "client", "cliff",
    "climb", "clinic", "clip", "clock", "clog", "close", "cloth", "cloud",
    "clown", "club", "clump", "cluster", "clutch", "coach", "coast", "coconut",
    "code", "coffee", "coil", "coin", "collect", "color", "column", "combine",
    "come", "comfort", "comic", "common", "company", "concert", "conduct", "confirm",
    "congress", "connect", "consider", "control", "convince", "cook", "cool", "copper",
    "copy", "coral", "core", "corn", "correct", "cost", "cotton", "couch",
    "country", "couple", "course", "cousin", "cover", "coyote", "crack", "cradle",
    "craft", "cram", "crane", "crash", "crater", "crawl", "crazy", "cream",
    "credit", "creek", "crew", "cricket", "crime", "crisp", "critic", "crop",
    "cross", "crouch", "crowd", "crucial", "cruel", "cruise", "crumble", "crunch",
    "crush", "cry", "crystal", "cube", "culture", "cup", "cupboard", "curious",
    "current", "curtain", "curve", "cushion", "custom", "cute", "cycle", "dad",
    "damage", "damp", "dance", "danger", "daring", "dash", "daughter", "dawn",
    "day", "deal", "debate", "debris", "decade", "december", "decide", "decline",
    "decorate", "decrease", "deer", "defense", "define", "defy", "degree", "delay",
    "deliver", "demand", "demise", "denial", "dentist", "deny", "depart", "depend",
    "deposit", "depth", "deputy", "derive", "describe", "desert", "design", "desk",
    "despair", "destroy", "detail", "detect", "develop", "device", "devote", "diagram",
    "dial", "diamond", "diary", "dice", "diesel", "diet", "differ", "digital",
    "dignity", "dilemma", "dinner", "dinosaur", "direct", "dirt", "disagree", "discover",
    "disease", "dish", "dismiss", "disorder", "display", "distance", "divert", "divide",
    "divorce", "dizzy", "doctor", "document", "dog", "doll", "dolphin", "domain",
    "donate", "donkey", "donor", "door", "dose", "double", "dove", "draft",
    "dragon", "drama", "drastic", "draw", "dream", "dress", "drift", "drill",
    "drink", "drip", "drive", "drop", "drum", "dry", "duck", "dumb",
    "dune", "during", "dust", "dutch", "duty", "dwarf", "dynamic", "eager",
    "eagle", "early", "earn", "earth", "easily", "east", "easy", "echo",
    "ecology", "economy", "edge", "edit", "educate", "effort", "egg", "eight",
    "either", "elbow", "elder", "electric", "elegant", "element", "elephant", "elevator",
    "elite", "else", "embark", "embody", "embrace", "emerge", "emotion", "employ",
    "empower", "empty", "enable", "enact", "end", "endless", "endorse", "enemy",
    "energy", "enforce", "engage", "engine", "enhance", "enjoy", "enlist", "enough",
    "enrich", "enroll", "ensure", "enter", "entire", "entry", "envelope", "episode",
    "equal", "equip", "era", "erase", "erode", "erosion", "error", "erupt",
    "escape", "essay", "essence", "estate", "eternal", "ethics", "evidence", "evil",
    "evoke", "evolve", "exact", "example", "excess", "exchange", "excite", "exclude",
    "excuse", "execute", "exercise", "exhaust", "exhibit", "exile", "exist", "exit",
    "exotic", "expand", "expect", "expire", "explain", "expose", "express", "extend",
    "extra", "eye", "eyebrow", "fabric", "face", "faculty", "fade", "faint",
    "faith", "fall", "false", "fame", "family", "famous", "fan", "fancy",
    "fantasy", "farm", "fashion", "fat", "fatal", "father", "fatigue", "fault",
    "favorite", "feature", "february", "federal", "fee", "feed", "feel", "female",
    "fence", "festival", "fetch", "fever", "few", "fiber", "fiction", "field",
    "figure", "file", "film", "filter", "final", "find", "fine", "finger",
    "finish", "fire", "firm", "first", "fiscal", "fish", "fit", "fitness",
    "fix", "flag", "flame", "flash", "flat", "flavor", "flee", "flight",
    "flip", "float", "flock", "floor", "flower", "fluid", "flush", "fly",
    "foam", "focus", "fog", "foil", "fold", "follow", "food", "foot",
    "force", "forest", "forget", "fork", "fortune", "forum", "forward", "fossil",
    "foster", "found", "fox", "fragile", "frame", "frequent", "fresh", "friend",
    "fringe", "frog", "front", "frost", "frown", "frozen", "fruit", "fuel",
    "fun", "funny", "furnace", "fury", "future", "gadget", "gain", "galaxy",
    "gallery", "game", "gap", "garage", "garbage", "garden", "garlic", "garment",
    "gas", "gasp", "gate", "gather", "gauge", "gaze", "general", "genius",
    "genre", "gentle", "genuine", "gesture", "ghost", "giant", "gift", "giggle",
    "ginger", "giraffe", "girl", "give", "glad", "glance", "glare", "glass",
    "glide", "glimpse", "globe", "gloom", "glory", "glove", "glow", "glue",
    "goat", "goddess", "gold", "good", "goose", "gorilla", "gospel", "gossip",
    "govern", "gown", "grab", "grace", "grain", "grant", "grape", "grass",
    "gravity", "great", "green", "grid", "grief", "grit", "grocery", "group",
    "grow", "grunt", "guard", "guess", "guide", "guilt", "guitar", "gun",
    "gym", "habit", "hair", "half", "hammer", "hamster", "hand", "happy",
    "harbor", "hard", "harsh", "harvest", "hat", "have", "hawk", "hazard",
    "head", "health", "heart", "heavy", "hedgehog", "height", "hello", "helmet",
    "help", "hen", "hero", "hidden", "high", "hill", "hint", "hip",
    "hire", "history", "hobby", "hockey", "hold", "hole", "holiday", "hollow",
    "home", "honey", "hood", "hope", "horn", "horror", "horse", "hospital",
    "host", "hotel", "hour", "hover", "hub", "huge", "human", "humble",
    "humor", "hundred", "hungry", "hunt", "hurdle", "hurry", "hurt", "husband",
    "hybrid", "ice", "icon", "idea", "identify", "idle", "ignore", "ill",
    "illegal", "illness", "image", "imitate", "immense", "immune", "impact", "impose",
    "improve", "impulse", "inch", "include", "income", "increase", "index", "indicate",
    "indoor", "industry", "infant", "inflict", "inform", "inhale", "inherit", "initial",
    "inject", "injury", "inmate", "inner", "innocent", "input", "inquiry", "insane",
    "insect", "inside", "inspire", "install", "intact", "interest", "into", "invest",
    "invite", "involve", "iron", "island", "isolate", "issue", "item", "ivory",
    "jacket", "jaguar", "jar", "jazz", "jealous", "jeans", "jelly", "jewel",
    "job", "join", "joke", "journey", "joy", "judge", "juice", "jump",
    "jungle", "junior", "junk", "just", "kangaroo", "keen", "keep", "ketchup",
    "key", "kick", "kid", "kidney", "kind", "kingdom", "kiss", "kit",
    "kitchen", "kite", "kitten", "kiwi", "knee", "knife", "knock", "know",
    "lab", "label", "labor", "ladder", "lady", "lake", "lamp", "language",
    "laptop", "large", "later", "latin", "laugh", "laundry", "lava", "law",
    "lawn", "lawsuit", "layer", "lazy", "leader", "leaf", "learn", "leave",
    "lecture", "left", "leg", "legal", "legend", "leisure", "lemon", "lend",
    "length", "lens", "leopard", "lesson", "letter", "level", "liar", "liberty",
    "library", "license", "life", "lift", "light", "like", "limb", "limit",
    "link", "lion", "liquid", "list", "little", "live", "lizard", "load",
    "loan", "lobster", "local", "lock", "logic", "lonely", "long", "loop",
    "lottery", "loud", "lounge", "love", "loyal", "lucky", "luggage", "lumber",
    "lunar", "lunch", "luxury", "lyrics", "machine", "mad", "magic", "magnet",
    "maid", "mail", "main", "major", "make", "mammal", "man", "manage",
    "mandate", "mango", "mansion", "manual", "maple", "marble", "march", "margin",
    "marine", "market", "marriage", "mask", "mass", "master", "match", "material",
    "math", "matrix", "matter", "maximum", "maze", "meadow", "mean", "measure",
    "meat", "mechanic", "medal", "media", "melody", "melt", "member", "memory",
    "mention", "menu", "mercy", "merge", "merit", "merry", "mesh", "message",
    "metal", "method", "middle", "midnight", "milk", "million", "mimic", "mind",
    "minimum", "minor", "minute", "miracle", "mirror", "misery", "miss", "mistake",
    "mix", "mixed", "mixture", "mobile", "model", "modify", "mom", "moment",
    "monitor", "monkey", "monster", "month", "moon", "moral", "more", "morning",
    "mosquito", "mother", "motion", "motor", "mountain", "mouse", "move", "movie",
    "much", "muffin", "mule", "multiply", "muscle", "museum", "mushroom", "music",
    "must", "mutual", "myself", "mystery", "myth", "naive", "name", "napkin",
    "narrow", "nasty", "nation", "nature", "near", "neck", "need", "negative",
    "neglect", "neither", "nephew", "nerve", "nest", "net", "network", "neutral",
    "never", "news", "next", "nice", "night", "noble", "noise", "nominee",
    "noodle", "normal", "north", "nose", "notable", "note", "nothing", "notice",
    "novel", "now", "nuclear", "number", "nurse", "nut", "oak", "obey",
    "object", "oblige", "obscure", "observe", "obtain", "obvious", "occur", "ocean",
    "october", "odor", "off", "offer", "office", "often", "oil", "okay",
    "old", "olive", "olympic", "omit", "once", "one", "onion", "online",
    "only", "open", "opera", "opinion", "oppose", "option", "orange", "orbit",
    "orchard", "order", "ordinary", "organ", "orient", "original", "orphan", "ostrich",
    "other", "outdoor", "outer", "output", "outside", "oval", "oven", "over",
    "own", "owner", "oxygen", "oyster", "ozone", "pact", "paddle", "page",
    "pair", "palace", "palm", "panda", "panel", "panic", "panther", "paper",
    "parade", "parent", "park", "parrot", "party", "pass", "patch", "path",
    "patient", "patrol", "pattern", "pause", "pave", "payment", "peace", "peanut",
    "pear", "peasant", "pelican", "pen", "penalty", "pencil", "people", "pepper",
    "perfect", "permit", "person", "pet", "phone", "photo", "phrase", "physical",
    "piano", "picnic", "picture", "piece", "pig", "pigeon", "pill", "pilot",
    "pink", "pioneer", "pipe", "pistol", "pitch", "pizza", "place", "planet",
    "plastic", "plate", "play", "please", "pledge", "pluck", "plug", "plunge",
    "poem", "poet", "point", "polar", "pole", "police", "pond", "pony",
    "pool", "popular", "portion", "position", "possible", "post", "potato", "pottery",
    "poverty", "powder", "power", "practice", "praise", "predict", "prefer", "prepare",
    "present", "pretty", "prevent", "price", "pride", "primary", "print", "priority",
    "prison", "private", "prize", "problem", "process", "produce", "profit", "program",
    "project", "promote", "proof", "property", "prosper", "protect", "proud", "provide",
    "public", "pudding", "pull", "pulp", "pulse", "pumpkin", "punch", "pupil",
    "puppy", "purchase", "purity", "purpose", "purse", "push", "put", "puzzle",
    "pyramid", "quality", "quantum", "quarter", "question", "quick", "quit", "quiz",
    "quote", "rabbit", "raccoon", "race", "rack", "radar", "radio", "rail",
    "rain", "raise", "rally", "ramp", "ranch", "random", "range", "rapid",
    "rare", "rate", "rather", "raven", "raw", "razor", "ready", "real",
    "reason", "rebel", "rebuild", "recall", "receive", "recipe", "record", "recycle",
    "reduce", "reflect", "reform", "refuse", "region", "regret", "regular", "reject",
    "relax", "release", "relief", "rely", "remain", "remember", "remind", "remove",
    "render", "renew", "rent", "reopen", "repair", "repeat", "replace", "report",
    "require", "rescue", "resemble", "resist", "resource", "response", "result", "retire",
    "retreat", "return", "reunion", "reveal", "review", "reward", "rhythm", "rib",
    "ribbon", "rice", "rich", "ride", "ridge", "rifle", "right", "rigid",
    "ring", "riot", "ripple", "risk", "ritual", "rival", "river", "road",
    "roast", "robot", "robust", "rocket", "romance", "roof", "rookie", "room",
    "rose", "rotate", "rough", "round", "route", "royal", "rubber", "rude",
    "rug", "rule", "run", "runway", "rural", "sad", "saddle", "sadness",
    "safe", "sail", "salad", "salmon", "salon", "salt", "salute", "same",
    "sample", "sand", "satisfy", "satoshi", "sauce", "sausage", "save", "say",
    "scale", "scan", "scare", "scatter", "scene", "scheme", "school", "science",
    "scissors", "scorpion", "scout", "scrap", "screen", "script", "scrub", "sea",
    "search", "season", "seat", "second", "secret", "section", "security", "seed",
    "seek", "segment", "select", "sell", "seminar", "senior", "sense", "sentence",
    "series", "service", "session", "settle", "setup", "seven", "shadow", "shaft",
    "shallow", "share", "shed", "shell", "sheriff", "shield", "shift", "shine",
    "ship", "shiver", "shock", "shoe", "shoot", "shop", "short", "shoulder",
    "shove", "shrimp", "shrug", "shuffle", "shy", "sibling", "sick", "side",
    "siege", "sight", "sign", "silent", "silk", "silly", "silver", "similar",
    "simple", "since", "sing", "siren", "sister", "situate", "six", "size",
    "skate", "sketch", "ski", "skill", "skin", "skirt", "skull", "slab",
    "slam", "sleep", "slender", "slice", "slide", "slight", "slim", "slogan",
    "slot", "slow", "slush", "small", "smart", "smile", "smoke", "smooth",
    "snack", "snake", "snap", "sniff", "snow", "soap", "soccer", "social",
    "sock", "soda", "soft", "solar", "soldier", "solid", "solution", "solve",
    "someone", "song", "soon", "sorry", "sort", "soul", "sound", "soup",
    "source", "south", "space", "spare", "spatial", "spawn", "speak", "special",
    "speed", "spell", "spend", "sphere", "spice", "spider", "spike", "spin",
    "spirit", "split", "spoil", "sponsor", "spoon", "sport", "spot", "spray",
    "spread", "spring", "spy", "square", "squeeze", "squirrel", "stable", "stadium",
    "staff", "stage", "stairs", "stamp", "stand", "start", "state", "stay",
    "steak", "steel", "stem", "step", "stereo", "stick", "still", "sting",
    "stock", "stomach", "stone", "stool", "story", "stove", "strategy", "street",
    "strike", "strong", "struggle", "student", "stuff", "stumble", "style", "subject",
    "submit", "subway", "success", "such", "sudden", "suffer", "sugar", "suggest",
    "suit", "summer", "sun", "sunny", "sunset", "super", "supply", "supreme",
    "sure", "surface", "surge", "surprise", "surround", "survey", "suspect", "sustain",
    "swallow", "swamp", "swap", "swarm", "swear", "sweet", "swift", "swim",
    "swing", "switch", "sword", "symbol", "symptom", "syrup", "system", "table",
    "tackle", "tag", "tail", "talent", "talk", "tank", "tape", "target",
    "task", "taste", "tattoo", "taxi", "teach", "team", "tell", "ten",
    "tenant", "tennis", "tent", "term", "test", "text", "thank", "that",
    "theme", "then", "theory", "there", "they", "thing", "this", "thought",
    "three", "thrive", "throw", "thumb", "thunder", "ticket", "tide", "tiger",
    "tilt", "timber", "time", "tiny", "tip", "tired", "tissue", "title",
    "toast", "tobacco", "today", "toddler", "toe", "together", "toilet", "token",
    "tomato", "tomorrow", "tone", "tongue", "tonight", "tool", "tooth", "top",
    "topic", "topple", "torch", "tornado", "tortoise", "toss", "total", "tourist",
    "toward", "tower", "town", "toy", "track", "trade", "traffic", "tragic",
    "train", "transfer", "trap", "trash", "travel", "tray", "treat", "tree",
    "trend", "trial", "tribe", "trick", "trigger", "trim", "trip", "trophy",
    "trouble", "truck", "true", "truly", "trumpet", "trust", "truth", "try",
    "tube", "tuition", "tumble", "tuna", "tunnel", "turkey", "turn", "turtle",
    "twelve", "twenty", "twice", "twin", "twist", "two", "type", "typical",
    "ugly", "umbrella", "unable", "unaware", "uncle", "uncover", "under", "undo",
    "unfair", "unfold", "unhappy", "uniform", "unique", "unit", "universe", "unknown",
    "unlock", "until", "unusual", "unveil", "update", "upgrade", "uphold", "upon",
    "upper", "upset", "urban", "urge", "usage", "use", "used", "useful",
    "useless", "usual", "utility", "vacant", "vacuum", "vague", "valid", "valley",
    "valve", "van", "vanish", "vapor", "various", "vast", "vault", "vehicle",
    "velvet", "vendor", "venture", "venue", "verb", "verify", "version", "very",
    "vessel", "veteran", "viable", "vibrant", "vicious", "victory", "video", "view",
    "village", "vintage", "violin", "virtual", "virus", "visa", "visit", "visual",
    "vital", "vivid", "vocal", "voice", "void", "volcano", "volume", "vote",
    "voyage", "wage", "wagon", "wait", "walk", "wall", "walnut", "want",
    "warfare", "warm", "warrior", "wash", "wasp", "waste", "water", "wave",
    "way", "wealth", "weapon", "wear", "weasel", "weather", "web", "wedding",
    "weekend", "weird", "welcome", "west", "wet", "whale", "what", "wheat",
    "wheel", "when", "where", "whip", "whisper", "wide", "width", "wife",
    "wild", "will", "win", "window", "wine", "wing", "wink", "winner",
    "winter", "wire", "wisdom", "wise", "wish", "witness", "wolf", "woman",
    "wonder", "wood", "wool", "word", "work", "world", "worry", "worth",
    "wrap", "wreck", "wrestle", "wrist", "write", "wrong", "yard", "year",
    "yellow", "you", "young", "youth", "zebra", "zero", "zone", "zoo",
];

/// Encodes 16-byte (12-word) or 32-byte (24-word) entropy into a canonical BIP-39 phrase.
pub fn entropy_to_mnemonic(entropy: &[u8]) -> Result<String, String> {
    let checksum_bits = match entropy.len() {
        16 => 4usize, // 128 + 4 = 132 = 12 * 11
        20 => 5usize, // 160 + 5 = 165 = 15 * 11
        24 => 6usize, // 192 + 6 = 198 = 18 * 11
        28 => 7usize, // 224 + 7 = 231 = 21 * 11
        32 => 8usize, // 256 + 8 = 264 = 24 * 11
        n => {
            return Err(format!(
                "unsupported BIP-39 entropy length {} bytes (expected 16, 20, 24, 28, or 32)",
                n
            ));
        }
    };
    let digest = sha256(entropy);
    let total_bits = entropy.len() * 8 + checksum_bits;
    let word_count = total_bits / 11;
    let mut words = Vec::with_capacity(word_count);

    let mut bit_idx = 0usize;
    for _ in 0..word_count {
        let mut idx = 0usize;
        for _ in 0..11 {
            let bit = if bit_idx < entropy.len() * 8 {
                (entropy[bit_idx / 8] >> (7 - (bit_idx % 8))) & 1
            } else {
                let c_bit = bit_idx - entropy.len() * 8;
                (digest[0] >> (7 - c_bit)) & 1
            };
            idx = (idx << 1) | (bit as usize);
            bit_idx += 1;
        }
        words.push(ENGLISH_WORDLIST[idx]);
    }
    Ok(words.join(" "))
}

/// Decodes and checksum-verifies a 12/15/18/21/24-word BIP-39 English phrase into raw entropy.
///
/// Only the canonical form is accepted: lowercase ASCII words joined by
/// single spaces. Uppercase, tabs/newlines, repeated or non-ASCII spaces
/// (NBSP, ideographic space, ...) must not silently canonicalise to the
/// same entropy, and no NFKD folding is applied to secret material.
pub fn mnemonic_to_entropy(phrase: &str) -> Result<Vec<u8>, String> {
    if phrase.is_empty()
        || !phrase.is_ascii()
        || phrase != phrase.to_ascii_lowercase()
        || phrase.starts_with(' ')
        || phrase.ends_with(' ')
        || phrase.contains("  ")
        || phrase.bytes().any(|b| b != b' ' && b.is_ascii_whitespace())
    {
        return Err(
            "non-canonical recovery phrase (expected lowercase words separated by single spaces)"
                .to_string(),
        );
    }
    let mut words: Vec<String> = phrase.split(' ').map(|w| w.to_string()).collect();
    let (ent_bytes, checksum_bits) = match words.len() {
        12 => (16usize, 4usize),
        15 => (20usize, 5usize),
        18 => (24usize, 6usize),
        21 => (28usize, 7usize),
        24 => (32usize, 8usize),
        n => {
            zeroize_strings(&mut words);
            return Err(format!(
                "invalid recovery phrase word count {} (expected 12 or 24 words)",
                n
            ));
        }
    };

    let mut indices = Vec::with_capacity(words.len());
    for (pos, w) in words.iter().enumerate() {
        match ENGLISH_WORDLIST.binary_search(&w.as_str()) {
            Ok(i) => indices.push(i as u16),
            Err(_) => {
                zeroize_strings(&mut words);
                zeroize_u16s(&mut indices);
                return Err(format!(
                    "word #{} is not in the BIP-39 English wordlist",
                    pos + 1
                ));
            }
        }
    }
    zeroize_strings(&mut words);

    let mut entropy = vec![0u8; ent_bytes];
    let mut checksum = 0u8;
    let mut bit_idx = 0usize;
    let ent_bits = ent_bytes * 8;
    for &idx in &indices {
        for shift in (0..11).rev() {
            let bit = ((idx >> shift) & 1) as u8;
            if bit_idx < ent_bits {
                entropy[bit_idx / 8] |= bit << (7 - (bit_idx % 8));
            } else {
                let c_bit = bit_idx - ent_bits;
                checksum |= bit << (checksum_bits - 1 - c_bit);
            }
            bit_idx += 1;
        }
    }
    zeroize_u16s(&mut indices);
    let expected_digest = sha256(&entropy);
    let expected_checksum = expected_digest[0] >> (8 - checksum_bits);
    if checksum != expected_checksum {
        zeroize_slice(&mut entropy);
        return Err("invalid BIP-39 recovery phrase checksum (check word spelling and order)".to_string());
    }
    Ok(entropy)
}

fn zeroize_slice(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid mutable reference to an initialized byte.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

fn zeroize_u16s(buf: &mut [u16]) {
    for w in buf.iter_mut() {
        // SAFETY: `w` is a valid mutable reference to an initialized u16.
        unsafe { std::ptr::write_volatile(w, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

fn zeroize_strings(list: &mut [String]) {
    for s in list.iter_mut() {
        // SAFETY: Overwriting every byte with ASCII NUL (0x00) preserves UTF-8 validity.
        unsafe { zeroize_slice(s.as_bytes_mut()) };
        s.clear();
    }
}

/// Lossless bijective encoding of a 32-byte Mastercoin shielded seed as a 24-word BIP-39 phrase.
pub fn seed32_to_mnemonic24(seed: &[u8; 32]) -> String {
    entropy_to_mnemonic(seed).expect("32-byte seed always encodes to 24 BIP-39 words")
}

/// Lossless decoding of a 24-word BIP-39 phrase back to a 32-byte Mastercoin shielded seed.
pub fn mnemonic24_to_seed32(phrase: &str) -> Result<[u8; 32], String> {
    let mut ent = mnemonic_to_entropy(phrase)?;
    if ent.len() != 32 {
        let count = (ent.len() * 8 + ent.len() / 4) / 11;
        zeroize_slice(&mut ent);
        return Err(format!(
            "expected a 24-word recovery phrase (got {} words)",
            count
        ));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&ent);
    zeroize_slice(&mut ent);
    Ok(out)
}

/// Converts a 24-word (exact bijective) OR 12-word (domain-separated SHA-256 expansion)
/// BIP-39 recovery phrase into a 32-byte Mastercoin shielded seed.
/// Other word counts (15/18/21) are refused: expanding weaker entropy
/// into an apparent 32-byte seed would overstate its security margin.
pub fn mnemonic_to_seed32(phrase: &str) -> Result<[u8; 32], String> {
    let mut ent = mnemonic_to_entropy(phrase)?;
    if ent.len() != 32 && ent.len() != 16 {
        let n = ent.len();
        zeroize_slice(&mut ent);
        return Err(format!(
            "expected a 12- or 24-word recovery phrase (got {n}-byte entropy)"
        ));
    }
    if ent.len() == 32 {
        let mut out = [0u8; 32];
        out.copy_from_slice(&ent);
        zeroize_slice(&mut ent);
        return Ok(out);
    }
    let mut preimage = Vec::with_capacity(40 + ent.len());
    preimage.extend_from_slice(b"MASTERCOIN_BIP39_ENTROPY_TO_SEED32_V1");
    preimage.extend_from_slice(&ent);
    zeroize_slice(&mut ent);
    let out = sha256(&preimage);
    zeroize_slice(&mut preimage);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex;

    #[test]
    fn wordlist_is_sorted_unique_and_canonical_count() {
        assert_eq!(ENGLISH_WORDLIST.len(), 2048);
        assert_eq!(ENGLISH_WORDLIST[0], "abandon");
        assert_eq!(ENGLISH_WORDLIST[2047], "zoo");
        for w in ENGLISH_WORDLIST.windows(2) {
            assert!(w[0] < w[1], "wordlist not strictly sorted at {} >= {}", w[0], w[1]);
        }
    }

    #[test]
    fn official_bip39_vectors_12_and_24_words() {
        // Official Trezor BIP-39 vectors:
        // 128-bit all-zeros -> 12 words
        let z16 = [0u8; 16];
        let m12 = entropy_to_mnemonic(&z16).unwrap();
        assert_eq!(
            m12,
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
        );
        assert_eq!(mnemonic_to_entropy(&m12).unwrap(), z16);

        // 256-bit all-zeros -> 24 words
        let z32 = [0u8; 32];
        let m24 = seed32_to_mnemonic24(&z32);
        assert_eq!(
            m24,
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art"
        );
        assert_eq!(mnemonic24_to_seed32(&m24).unwrap(), z32);

        // 256-bit all-0xFF -> 24 words
        let f32 = [0xffu8; 32];
        let mf24 = seed32_to_mnemonic24(&f32);
        assert_eq!(
            mf24,
            "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote"
        );
        assert_eq!(mnemonic24_to_seed32(&mf24).unwrap(), f32);

        // Official Trezor vector: f585c11aec520db57dd353c69554b21a89b20fb0650966fa0a9d6f74fd989d8f
        let vec_ent = hex::decode("f585c11aec520db57dd353c69554b21a89b20fb0650966fa0a9d6f74fd989d8f").unwrap();
        let vec_m = entropy_to_mnemonic(&vec_ent).unwrap();
        assert_eq!(
            vec_m,
            "void come effort suffer camp survey warrior heavy shoot primary clutch crush open amazing screen patrol group space point ten exist slush involve unfold"
        );
        assert_eq!(mnemonic_to_entropy(&vec_m).unwrap(), vec_ent);
    }

    #[test]
    fn rejects_bad_checksum_unknown_word_and_bad_length() {
        // Bad checksum (last word changed from art -> zoo)
        let bad_cs = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon zoo";
        assert!(mnemonic24_to_seed32(bad_cs).unwrap_err().contains("checksum"));

        // Unknown word (lowercase canonical form) — must NOT echo secret/unknown token text into error string
        let bad_w = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon supersecrettoken999";
        let bad_err = mnemonic_to_entropy(bad_w).unwrap_err();
        assert!(bad_err.contains("not in the BIP-39"));
        assert!(bad_err.contains("word #12"));
        assert!(!bad_err.contains("SuperSecretToken999"));
        assert!(!bad_err.contains("supersecrettoken999"));

        // Wrong word count
        assert!(mnemonic_to_entropy("abandon abandon").unwrap_err().contains("word count"));

        // 12-word phrase deterministically expands via mnemonic_to_seed32
        let m12 = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let s1 = mnemonic_to_seed32(m12).unwrap();
        let s2 = mnemonic_to_seed32(m12).unwrap();
        assert_eq!(s1, s2);
        assert_ne!(s1, [0u8; 32]);
    }

    #[test]
    fn rejects_noncanonical_phrase_forms_and_weak_seed32_word_counts() {
        // 15/18/21-word phrases are valid BIP-39 entropy but must not mint a seed32.
        for n in [20usize, 24, 28] {
            let m = entropy_to_mnemonic(&vec![0u8; n]).unwrap();
            assert!(mnemonic_to_seed32(&m).is_err(), "{n}-byte entropy phrase must not seed32");
            assert!(mnemonic_to_entropy(&m).is_ok(), "entropy decoding stays BIP-39 general");
        }
        let m12 = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        // Uppercase, tabs/newlines, repeated/ideographic spaces must not silently canonicalise.
        assert!(mnemonic_to_entropy(&m12.to_ascii_uppercase()).is_err());
        assert!(mnemonic_to_entropy(&m12.replace(' ', "\t")).is_err());
        assert!(mnemonic_to_entropy(&m12.replace(' ', "  ")).is_err());
        assert!(mnemonic_to_entropy(&m12.replace(' ', "\u{3000}")).is_err());
        assert!(mnemonic_to_entropy(&format!(" {m12}")).is_err());
    }
}

