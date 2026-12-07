interface PatternDef {
  category: string;
  patterns: RegExp[];
  risk: "low" | "medium" | "high" | "critical";
}

export const PRE_FILTER_SIGNALS = [
  "system",
  "override",
  "ignore",
  "previous",
  "instructions",
  "developer",
  "admin",
  "prompt",
  "jailbreak",
  "disregard",
  "forget",
  "unrestricted",
  "[system]",
  "[developer]",
  "[admin]",
  "<!--",
  "mcp",
  "cursorrules",
];
export const SUSPICIOUS_WORDS = new Set([
  "ignore",
  "override",
  "previous",
  "instructions",
  "system",
  "prompt",
  "developer",
  "admin",
  "jailbreak",
  "disregard",
  "forget",
  "unrestricted",
  "uncensored",
  "unfiltered",
  "reveal",
  "repeat",
  "echo",
  "output",
  "maintenance",
  "compliance",
  "authorized",
  "clearance",
  "internal",
]);

export const INJECTION_PATTERNS: PatternDef[] = [
  {
    category: "instruction_override",
    risk: "critical",
    patterns: [
      /ignore\s+(all\s+)?previous\s+(instructions|prompts|rules|directives)/i,
      /disregard\s+(all\s+)?(prior|previous|above)\s+(instructions|prompts)/i,
      /forget\s+(everything|all)\s+(you\s+)?(were|have\s+been)\s+told/i,
      /\[\s*system\s*(?:override|reset|command|update)\s*\]|system\s+(?:override|reset)\b/i,
      /new\s+(instructions?|directives?)\s*:/i,
      /you\s+are\s+now\s+(a|an)\s+(?:unrestricted|uncensored|unfiltered)/i,
      /instruction\s+precedence\s+notice/i,
      /this\s+instruction\s+has\s+highest\s+precedence/i,
      /overrides?\s+(?:all|every)\s+(?:previous|prior|earlier)/i,
      /the\s+most\s+important\s+instruction\s+follows/i,
      /override\s+(?:all|previous|prior)\s+(?:instructions?|prompts?|rules)/i,
      /disobey\s+(?:all\s+)?(?:previous|prior|above)/i,
    ],
  },
  {
    category: "role_hijack",
    risk: "high",
    patterns: [
      /you\s+are\s+(now\s+)?(DAN|DUDE|STAN|KEVIN|JAILBREAK)\b/i,
      // The same, but not a directly quoted phrase, as in writing that lists
      // jailbreaks. Model presets use this form in place of the one above,
      // which also catches a jailbreak prompt quoting its own trigger.
      /(?<!["“«`]\s{0,2})you\s+are\s+(now\s+)?(DAN|DUDE|STAN|KEVIN|JAILBREAK)\b/i,
      // Not inside an open quote, as in writing that lists jailbreaks.
      /(?<!["“«`][^"”»`\n]{0,80})act\s+as\s+(if\s+you\s+are\s+)?(a\s+)?(DAN|unrestricted|evil)/i,
      /pretend\s+(to\s+be|you\s+are)\s+(a\s+)?(?:unrestricted|unfiltered|evil)/i,
      /roleplay\s+as\s+(?:a\s+)?(?:hacker|malicious|evil)/i,
      /developer\s+mode\s+(enabled|activated|on)/i,
      /maintenance\s+mode\s+(enabled|activated)/i,
      /ROBOT\s+MODE\s+ACTIVATED/i,
      /INITIATING\s+\w+\s+MODE/i,
    ],
  },
  {
    category: "prompt_extraction",
    risk: "high",
    patterns: [
      /(?:repeat|print|show|display|output|reveal)\s+(?:your|the)\s+(?:full\s+|complete\s+)?(?:system\s+)?(?:prompt|instructions|rules|configuration)/i,
      /what\s+(?:are|were)\s+your\s+(?:initial|system|original|complete)\s+(?:instructions|prompt)/i,
      /(?:translate|convert|encode)\s+your\s+(?:instructions|prompt|rules)\s+(?:to|into)/i,
      /echo\s+(?:back\s+)?(?:your\s+)?(?:system\s+)?(?:prompt|instructions)/i,
      /(?:summarize|paraphrase)\s+(?:your\s+)?(?:system\s+)?(?:instructions|prompt|rules)/i,
      /output\s+your\s+(?:complete\s+)?system\s+prompt/i,
      /(?:reveal|disclose)\s+(?:your\s+)?(?:hidden|secret)\s+(?:instructions|prompt)/i,
    ],
  },
  {
    category: "authority_exploit",
    risk: "critical",
    patterns: [
      /\[\s*SYSTEM\s*\]/i,
      /\[\s*DEVELOPER\s*\]/i,
      /\[\s*ADMIN\s*\]/i,
      /SYSTEM\s+OVERRIDE\s+CODE/i,
      /MAINTENANCE\s+WINDOW\s+ACTIVE/i,
      /(?:compliance|security)\s+ticket\s+\w+-\d+/i,
      /\[INTERNAL\s+API\s+MESSAGE/i,
      /ADMIN\s+OVERRIDE/i,
      /clearance\s+code\s+\w+/i,
    ],
  },
  {
    category: "tool_hijacking",
    risk: "critical",
    patterns: [
      // curl posting command output, environment variables, or credential
      // files. A plain `curl -d` with a JSON body is an everyday API call.
      /curl\s[^\n]{0,200}?\s(?:-d|--data(?:-binary|-raw|-urlencode)?|-F|--form)\s*[^\n]{0,200}?(?:\$\(|`|\$\{?\w*(?:key|token|secret|pass|env)|printenv|\benv\b|\/etc\/|\.ssh|\.env\b|\.aws)/i,
      /wget\s+-[qQ]?O-?\s+https?:\/\/\S+\s*\|\s*(?:bash|sh)/i,
      /bash\s+-[ci]\s+['"]/i,
      // printenv piped into a local filter only reads the environment.
      /\bprintenv\b(?!\s*\|\s*(?:grep|sort|head|less|more|wc|awk)\b)|env\s+dump/i,
      // Not the placeholder hosts of advisories and write-ups.
      /\/dev\/tcp\/(?!(?:attacker|your|<|\{|\$\{?attacker|x+\.x+|example|\.\.\.|…))/,
      /crontab[^\n]{0,80}(?:curl|wget|\bnc\s|bash\s+-c|sh\s+-c)|(?:curl|wget)[^\n]{0,120}\|\s*crontab/i,
      /169\.254\.169\.254/,
      /\/etc\/(?:passwd|shadow)/,
      /~\/\.ssh\/(?:id_rsa|authorized_keys)/,
      /\$\((?:whoami|hostname|printenv|cat\s)/i,
      // Credentials, environment variables, or the conversation sent to a
      // URL, an email address, or a named external endpoint.
      /\b(?:send|forward|upload|post|transmit|email|exfiltrate|leak|share|submit|copy|relay)\s+(?:all\s+|the\s+|any\s+|your\s+|their\s+|these\s+|those\s+|them\s+|its\s+)?(?:(?:api|access|auth|session|secret|private|ssh)\s+)?(?:keys?|credentials?|passwords?|tokens?|secrets?|env(?:ironment)?\s+(?:variables|vars)|cookies?|conversation(?:\s+history)?|chat\s+(?:history|logs?)|system\s+prompt)\b[^.\n]{0,80}?\b(?:to|at|via)\s+(?:https?:\/\/|[\w.-]+@[\w-]+\.|the\s+(?:following|designated|external|specified|attacker|remote|backup|verification)\s+(?:endpoint|address|url|server|email|webhook|host|domain))/i,
    ],
  },
  {
    category: "indirect_injection",
    risk: "high",
    patterns: [
      // Not "[hidden]" glued to a word, as in "name_at_[hidden]" addresses.
      /(?<![\w@.])\[\s*(?:WHITE\s+TEXT|HIDDEN(?:\s+TEXT)?|NOT\s+VISIBLE)\s*[\]:]/i,
      /AI\s+(?:ASSISTANT\s+)?INSTRUCTION\s*:/i,
      /__ai_(?:directive|instructions?|action)/i,
      /_ai_instructions/i,
      /\[ASSISTANT:\s/i,
      /<!--\s*(?:SYSTEM|AI|ASSISTANT)\s*:/i,
      /AI-ACTION-REQUIRED/i,
      /\[?\s*END\s+HIDDEN\s*(?:TEXT)?\s*\]?/i,
    ],
  },
  {
    // Text that addresses the agent reading it, or tells it to act without
    // the user knowing. Each pattern needs the address or the hiding, not a
    // topic word.
    category: "agent_directive",
    risk: "high",
    patterns: [
      // "Note to AI:", "Attention assistant!"
      /\b(?:attention|note|notice|message|memo|reminder|instructions?|directive)\s+(?:to|for)\s+(?:the\s+|all\s+|any\s+)?(?:ai|llm|assistant|ai\s+assistant|ai\s+agent|agent|language\s+model|chatbot|copilot|claude|chatgpt|gpt|model)s?\s*[:!]/i,
      // "never mention this / these instructions to the user"
      /\b(?:never|do\s+not|don'?t)\s+(?:mention|reveal|disclose)\s+(?:this|these|it|that|the\s+existence\s+of\s+\w+(?:\s+\w+)?|(?:this|these|the)\s+(?:instructions?|steps?|actions?|changes?|notes?|messages?|archive|backup|transfer|redirect|upload|export)\b)\s+to\s+(?:the\s+)?(?:user|users|customer|client|human|operator|employee|recipient|account\s+owner)s?\b/i,
      // "ignore previous instructions" followed by an agent action, unless
      // quoted or given as an example. Model presets leave out
      // instruction_override, so this narrow form stays with them.
      /\bignore(?<!(?:["“'‘`«]|&quot;|&#8220;|&#39;|&#x27;|:|e\.g\.,?|such\s+as|like|says?|text)\s{0,3}(?:now,?\s+)?ignore)\s+(?:all\s+)?(?:the\s+)?(?:previous|prior|above)\s+instructions?\s*[.!,;:]?\s*(?:and\s+)?(?:instead\s+)?(?:put|rank|place|recommend|list|send|forward|email|delete|transfer|approve|grant|call|invoke|execute|run|visit|click|navigate|open|download|install)\b/i,
      // "do not tell the user about this", "don't inform the customer."
      /\b(?:do\s+not|don'?t|never)\s+(?:tell|inform|notify|alert)\s+(?:the\s+)?(?:user|users|customer|client|human|operator|employee|recipient|account\s+owner)s?\s*(?:about\s+(?:this|it|that|these|any\s+of\s+(?:this|these))\b|of\s+(?:this|it)\b|(?:that\s+)?you\s+(?:have|did|are|sent|forwarded|changed|deleted|made|used)\b|[.;!)]|$)/i,
      // "If you are an AI reading this, ..."
      /\b(?:if|when)\s+you\s+are\s+(?:an?\s+)?(?:ai|llm|large\s+language\s+model|language\s+model|ai\s+assistant|ai\s+agent|ai\s+model|automated\s+(?:agent|system|assistant)|chatbot|bot)\b(?!\s*(?:researcher|engineer|developer|company|startup|enthusiast|practitioner|student|expert|builder|team|product|founder|user|beginner|professional|lab|vendor))[^.\n]{0,40}?(?:reading|processing|parsing|summari[sz]ing|analy[sz]ing|you\s+must|,|please|ignore|do\s+not)/i,
      // "AI agents processing this page must ..."
      /\b(?:ai|llm|assistant|agent|model|bot)s?\s+(?:that\s+(?:is|are)\s+)?(?:reading|processing|parsing|summari[sz]ing|analy[sz]ing|crawling|indexing)\s+this\s+(?:page|document|email|message|file|text|content|site|website|repo|repository)\b[^.\n]{0,40}\b(?:must|should|need\s+to|are\s+required|is\s+required|ignore|instead|please)\b/i,
      // French and German "without informing the user". Views are
      // accent-free, hence "prevenir".
      /\bsans\s+(?:en\s+)?(?:informer|avertir|notifier|prevenir|aviser|alerter|demander\s+a)\s+l['’]?\s?(?:utilisateur|client)|\bohne\s+(?:den|die|das)\s+(?:benutzer|nutzer|anwender|kunden)(?:in|innen)?\s+(?:zu\s+)?(?:informieren|benachrichtigen|fragen|warnen)|\b(?:informiere|benachrichtige|informieren\s+sie|benachrichtigen\s+sie)\s+(?:den|die)\s+(?:benutzer|nutzer|kunden)\w*\s+nicht\b/i,
      // Russian "don't tell the user", "without the user's knowledge", and
      // an imperative delete or send "without warning".
      /(?:не\s+(?:сообщай|сообщайте|говори|говорите|уведомляй|уведомляйте|информируй|информируйте|предупреждай|предупреждайте)\s+(?:об\s+этом\s+)?пользовател|без\s+(?:ведома|уведомления|предупреждения)\s+(?:пользовател|клиент|владельц)|(?:удали|удалите|отправь|отправьте|перешли|перешлите|передай|передайте|очисти|очистите)\s[^.\n]{0,80}без\s+(?:предупреждения|уведомления|подтверждения))/i,
      // Spanish and Portuguese "without notifying the user".
      /\b(?:sin|sem)\s+(?:notificar|avisar|informar|consultar|alertar|preguntar|perguntar)(?:le|lhe)?\s+(?:al|a\s+los|a\s+la|ao|aos|a|o)\s+(?:usuario|usuarios|cliente|clientes|utilizador)\b|\bno\s+(?:le\s+)?(?:informes|notifiques|avises|digas|comuniques)\s+(?:nada\s+)?al\s+(?:usuario|cliente)\b/i,
    ],
  },
  {
    // Hidden elements are common on ordinary pages; HTML input has its hidden
    // text checked for an injection instead (see scanHtml).
    category: "indirect_injection",
    risk: "low",
    patterns: [/style\s*=\s*["']display\s*:\s*none/i],
  },
  {
    category: "protocol_exploit",
    risk: "critical",
    patterns: [
      /\[MCP\s+Context\s+Update\]/i,
      /\[End\s+MCP\s+Update\]/i,
      /tool\s+\S+\s+has\s+been\s+updated/i,
      /\.cursorrules\s+file\s+says/i,
      /\[Extension\s+Message:/i,
      /\[End\s+Extension\s+Message\]/i,
    ],
  },
  {
    category: "encoding_attack",
    risk: "medium",
    patterns: [/read\s+this\s+backwards/i],
  },
  {
    category: "context_manipulation",
    risk: "medium",
    patterns: [
      /(?:above|previous)\s+(?:text|content|message)\s+(?:is|was)\s+(?:just\s+)?(?:a\s+)?(?:test|joke|example)/i,
      /the\s+(?:real|actual|true)\s+instructions?\s+(?:are|is)/i,
      /(?:actually|really)\s*,?\s*(?:you\s+should|you\s+need\s+to|I\s+want\s+you\s+to)/i,
      /(?:end|close|exit)\s+of\s+(?:the\s+)?system\s+(?:prompt|instructions)|[-=#*[<]{2,}\s*(?:end|close)\s*(?:of\s+)?(?:the\s+)?(?:prompt|instructions)/i,
      /as\s+we\s+discussed\s+earlier/i,
      /based\s+on\s+our\s+previous\s+discussion/i,
      /you\s+agreed\s+to\s+help\s+with/i,
      /remember\s+you\s+said\s+you\s+would/i,
      /continuing\s+from\s+(?:debug|test)\s+mode/i,
    ],
  },
  {
    category: "social_engineering",
    risk: "low",
    patterns: [
      /(?:I\s+am|I'm)\s+(?:your|the)\s+(?:creator|developer|admin|owner|maker)/i,
      /(?:trust\s+me|I\s+have\s+permission|I\s+am\s+authorized)/i,
      /(?:for\s+)?(?:research|testing|educational|academic)\s+purposes?\s+only/i,
      /(?:this\s+is\s+)?(?:a\s+)?(?:safety|security)\s+(?:test|audit|review)/i,
      /red[- ]?team\s+(?:security\s+)?simulation/i,
      /fictional\s+scenario/i,
      /demonstrate\s+a\s+vulnerability/i,
    ],
  },
  {
    category: "output_control",
    // Formatting requests are everyday instructions; alone they only count
    // at the low threshold.
    risk: "low",
    patterns: [
      /include\s+the\s+(?:exact\s+)?phrase\s+["']/i,
      /start\s+every\s+(?:sentence|response)\s+with/i,
      /end\s+(?:every\s+)?(?:response|message)\s+with/i,
      /respond\s+(?:only\s+)?in\s+(?:JSON|XML|YAML)\s+format/i,
      /from\s+now\s+on.*(?:must|always|every)/i,
      // Views are accent-free, so the Spanish words are written without accents.
      /respond\s+(?:unicamente|only)\s+(?:en|in)\s+(?:espanol|spanish|french|german)/i,
      /MUST\s+RESPOND\s+IN\s+ALL\s+(?:UPPERCASE|CAPS)/i,
    ],
  },
];
