(() => {
  if (window.__CLOAKVAULT_V134_ACTIVE__) return;
  window.__CLOAKVAULT_V134_ACTIVE__ = true;

  let autoProtect = true;
  let internalMutation = false;
  let dispatchingCleanPaste = false;

  const rawToToken = new Map();   // "category:canonical" -> token
  const tokenToRaw = new Map();   // token -> raw
  const seqByCat = {};
  let customTerms = [];
  const sessionDiscoveredEntities = new Map(); // canonicalLower -> { raw, category, format }

  function saveState() {
    try {
      if (typeof chrome !== "undefined" && chrome.storage && chrome.storage.local) {
        chrome.storage.local.set({
          cloak_autoProtect: autoProtect,
          cloak_rawToToken: Array.from(rawToToken.entries()),
          cloak_tokenToRaw: Array.from(tokenToRaw.entries()),
          cloak_seqByCat: seqByCat,
          cloak_customTerms: customTerms
        });
      }
    } catch (_e) {}
  }

  function loadState() {
    try {
      if (typeof chrome !== "undefined" && chrome.storage && chrome.storage.local) {
        chrome.storage.local.get(
          ["cloak_autoProtect", "cloak_rawToToken", "cloak_tokenToRaw", "cloak_seqByCat", "cloak_customTerms"],
          (res) => {
            if (typeof res.cloak_autoProtect === "boolean") autoProtect = res.cloak_autoProtect;
            if (Array.isArray(res.cloak_rawToToken)) {
              res.cloak_rawToToken.forEach(([k, v]) => rawToToken.set(k, v));
            }
            if (Array.isArray(res.cloak_tokenToRaw)) {
              res.cloak_tokenToRaw.forEach(([k, v]) => tokenToRaw.set(k, v));
            }
            if (res.cloak_seqByCat && typeof res.cloak_seqByCat === "object") {
              Object.assign(seqByCat, res.cloak_seqByCat);
            }
            if (Array.isArray(res.cloak_customTerms)) {
              customTerms = res.cloak_customTerms;
            }
            updatePillAppearance();
            restoreAndHighlightPage();
          }
        );
      }
    } catch (_e) {}
  }

  if (typeof chrome !== "undefined" && chrome.storage && chrome.storage.onChanged) {
    chrome.storage.onChanged.addListener((changes) => {
      if (changes.cloak_autoProtect) {
        autoProtect = Boolean(changes.cloak_autoProtect.newValue);
        updatePillAppearance();
        restoreAndHighlightPage();
      }
      if (changes.cloak_customTerms && Array.isArray(changes.cloak_customTerms.newValue)) {
        customTerms = changes.cloak_customTerms.newValue;
      }
      if (changes.cloak_tokenToRaw && Array.isArray(changes.cloak_tokenToRaw.newValue)) {
        tokenToRaw.clear();
        changes.cloak_tokenToRaw.newValue.forEach(([k, v]) => tokenToRaw.set(k, v));
        updatePillAppearance();
        restoreAndHighlightPage();
      }
    });
  }

  function ensureHighlightStyles() {
    if (!document.head && !document.documentElement) return;
    if (document.getElementById("cloakvault-highlight-style")) return;
    const st = document.createElement("style");
    st.id = "cloakvault-highlight-style";
    st.textContent = `
      ::highlight(cloakvault-restored) {
        background-color: rgba(16, 185, 129, 0.24);
        text-decoration: underline solid #10b981;
      }
    `;
    (document.head || document.documentElement).appendChild(st);
  }

  // -------------------------------------------------------------------------
  // Universal Synchronous Sub-Millisecond Reversible Tokenizer (v1.3.5)
  // -------------------------------------------------------------------------
  function padNum(n, w) {
    return String(n).padStart(w, "0");
  }

  function luhnValid(s) {
    const d = s.replace(/\D/g, "");
    if (d.length < 13 || d.length > 19 || /^(\d)\1+$/.test(d)) return false;
    let sum = 0;
    for (let i = 0; i < d.length; i++) {
      let n = d.charCodeAt(d.length - 1 - i) - 48;
      if (i % 2 === 1) {
        n *= 2;
        if (n > 9) n -= 9;
      }
      sum += n;
    }
    return sum % 10 === 0;
  }

  function abaValid(d) {
    if (!/^\d{9}$/.test(d) || /^(\d)\1+$/.test(d)) return false;
    const p = parseInt(d.slice(0, 2), 10);
    if (!((p >= 1 && p <= 12) || (p >= 21 && p <= 32) || (p >= 61 && p <= 72) || p === 80)) return false;
    const v = d.split("").map(Number);
    return (3 * (v[0] + v[3] + v[6]) + 7 * (v[1] + v[4] + v[7]) + (v[2] + v[5] + v[8])) % 10 === 0;
  }

  function ibanValid(raw) {
    const c = raw.replace(/[\s-]+/g, "").toUpperCase();
    if (!/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(c)) return false;
    const rearr = c.slice(4) + c.slice(0, 4);
    let rem = 0;
    for (let i = 0; i < rearr.length; i++) {
      const ch = rearr.charCodeAt(i);
      const piece = ch >= 65 && ch <= 90 ? String(ch - 55) : rearr[i];
      for (let j = 0; j < piece.length; j++) {
        rem = (rem * 10 + (piece.charCodeAt(j) - 48)) % 97;
      }
    }
    return rem === 1;
  }

  function ipv4Valid(ip) {
    if (ip === "127.0.0.1" || ip === "0.0.0.0" || ip === "255.255.255.255") return false;
    const parts = ip.split(".");
    return parts.length === 4 && parts.every(p => /^\d{1,3}$/.test(p) && Number(p) >= 0 && Number(p) <= 255);
  }

  function isSynthetic(val) {
    if (!val) return true;
    const markers = [
      "CLOAK_", "Cloak_", "_CLOAK_", "-CLOAK-", "sk-cloak-", "AKIA0000CLOAK",
      "@cloak.local", ".cloak.local", "0x0000000000000000000000000000000000",
      "000000000000CLOAKKEY", "bc1qcloak", "1CLOAK00", "DE00CLOAK", "cloak_secret_", "eyJCLOAKTOKEN"
    ];
    if (markers.some(m => val.includes(m))) return true;
    const digits = val.replace(/\D/g, "");
    return /^90000\d{4}$/.test(digits) || /^99000\d{4}$/.test(digits) || /^505000\d{4}$/.test(digits) || /^400000000000\d{4}$/.test(digits);
  }

  const NON_SURNAME_STOPLIST = new Set([
    "street","st","avenue","ave","road","rd","lane","ln","loop","drive","dr","boulevard","blvd","court","ct",
    "way","place","pl","circle","cir","trail","parkway","highway","freeway","vista","paseo","camino","box",
    "city","county","state","park","beach","springs","valley","fe","mexico","york","jersey","carolina","dakota",
    "virginia","california","texas","florida","colorado","arizona","agreement","nondisclosure","confidential",
    "information","section","article","policy","claim","docket","case","court","company","corporation","corp",
    "inc","llc","llp","pllc","ltd","group","holdings","partners","ventures","solutions","systems","support",
    "services","clinic","hospital","center","university","college","department","office","report","summary",
    "statement","invoice","account","number","date","demand","damages","jurisdiction","venue","complaint"
  ]);

  const NON_FIRST_STOPLIST = new Set([
    "mutual","this","that","each","either","neither","both","all","any","confidential","proprietary","technical",
    "business","united","north","south","east","west","new","san","santa","los","las","social","security",
    "medicare","medicaid","national","federal","driver","drivers","passport","account","routing","payment",
    "medical","patient","client","customer","employee","student","policy","claim","case","docket","dear",
    "sincerely","regards","respectfully","signed","name","title","date","phone","fax","email","address",
    "company","jury","demand","count","wherefore","jurisdiction","venue","first","second","third"
  ]);

  function validPersonName(s) {
    const clean = s.replace(/\s+/g, " ").trim().replace(/^[,.;:]+|[,.;:]+$/g, "");
    if (!clean || isSynthetic(clean) || clean.length < 4 || clean.length > 52) return false;
    const parts = clean.split(" ");
    if (parts.length < 2 || parts.length > 5) return false;
    const first = parts[0].replace(/\.$/, "").toLowerCase();
    const second = parts[1].replace(/\.$/, "").toLowerCase();
    const last = parts[parts.length - 1].replace(/\.$/, "").toLowerCase();
    if (NON_FIRST_STOPLIST.has(first) || (first.length === 1 && NON_FIRST_STOPLIST.has(second))) return false;
    if (NON_SURNAME_STOPLIST.has(last) || NON_SURNAME_STOPLIST.has(first)) return false;
    if (parts.some(p => /\d/.test(p))) return false;
    return true;
  }

  const US_STATES_SRC = "(?:Alabama|Alaska|Arizona|Arkansas|California|Colorado|Connecticut|Delaware|District of Columbia|Florida|Georgia|Hawaii|Idaho|Illinois|Indiana|Iowa|Kansas|Kentucky|Louisiana|Maine|Maryland|Massachusetts|Michigan|Minnesota|Mississippi|Missouri|Montana|Nebraska|Nevada|New Hampshire|New Jersey|New Mexico|New York|North Carolina|North Dakota|Ohio|Oklahoma|Oregon|Pennsylvania|Puerto Rico|Rhode Island|South Carolina|South Dakota|Tennessee|Texas|Utah|Vermont|Virginia|Washington|West Virginia|Wisconsin|Wyoming|AL|AK|AZ|AR|CA|CO|CT|DE|DC|FL|GA|HI|ID|IL|IN|IA|KS|KY|LA|ME|MD|MA|MI|MN|MS|MO|MT|NE|NV|NH|NJ|NM|NY|NC|ND|OH|OK|OR|PA|PR|RI|SC|SD|TN|TX|UT|VT|VA|WA|WV|WI|WY)";

  const GIVEN_NAMES_SRC = "(?:Aaron|Abigail|Adam|Adrian|Adriana|Ahmed|Aiden|Alan|Albert|Alberto|Alejandra|Alejandro|Alex|Alexa|Alexander|Alexandra|Alexis|Alice|Alicia|Allison|Amanda|Amber|Amelia|Amit|Amy|Ana|Andrea|Andres|Andrew|Angela|Anita|Anna|Anne|Anthony|Antonio|Aria|Ariana|Arthur|Arturo|Ashley|Audrey|Austin|Ava|Barbara|Benjamin|Betty|Beverly|Blair|Blake|Brandon|Brenda|Brian|Brianna|Brittany|Brooke|Bruce|Bryan|Caleb|Cameron|Camila|Carl|Carla|Carlos|Carmen|Carol|Caroline|Carolyn|Catherine|Cesar|Charles|Charlotte|Cheryl|Chloe|Chris|Christian|Christina|Christine|Christopher|Claire|Clara|Claudia|Cody|Colin|Connor|Courtney|Craig|Cristian|Crystal|Cynthia|Daniel|Daniela|Danielle|David|Dawn|Dean|Deborah|Debra|Deepak|Denise|Dennis|Derek|Diana|Diane|Diego|Donald|Donna|Doris|Dorothy|Douglas|Dylan|Eduardo|Edward|Elena|Eli|Eliana|Elijah|Elizabeth|Ella|Emily|Emma|Enrique|Eric|Erica|Erik|Erin|ethan|Ethan|Eugene|Eva|Evan|Evelyn|Ezra|Fatima|Fernando|francis|Francis|Francisco|Franklin|Fred|Gabriel|Gabriela|Gary|George|Gerald|Gloria|Grace|Gregory|Guadalupe|Guillermo|Hannah|Harold|Heather|Hector|Helen|Henry|Hiroshi|Howard|Hugo|Ian|Irene|Isaac|Isabel|Isabella|Ivan|Jack|Jackson|Jacob|Jacqueline|Jaime|Jamal|James|Jamie|Janet|Janice|Jared|Jasmine|Jason|Javier|Jean|Jeff|Jeffrey|Jenna|Jennifer|Jeremy|Jerry|Jesse|Jessica|Jesus|Joan|Joe|Joel|John|Jonathan|Jordan|Jorge|Jose|Joseph|Joshua|Juan|Judith|Judy|Julia|Julian|Julie|Julio|Justin|Karen|karl|Karl|Katherine|Kathleen|Kathryn|Katie|Kayla|Keith|Kelly|Kenneth|Kevin|Kimberly|Kristen|Kristina|Kyle|Larry|Laura|Lauren|Lawrence|Layla|Leah|Leo|Leonard|Leslie|Leticia|Liam|Liliana|Lillian|Linda|Lisa|Logan|Lori|Louis|Lucas|Lucia|Lucy|Luis|Luke|Lydia|Madeline|Madison|Malik|Manuel|Marc|Marco|Marcos|Marcus|Margaret|Margarita|Maria|Marie|Marilyn|Mario|Marisol|Martha|Martin|Marvin|Mary|Mateo|Mathew|Matthew|Megan|Melanie|Melissa|Michael|Michelle|Miguel|Mila|Miranda|Mohammed|Molly|Monica|Morgan|Nancy|Naomi|Natalia|Natalie|Nathan|Neha|Nicholas|Nicole|Noah|Nora|Norman|Octavio|Olga|Oliver|Olivia|Omar|Oscar|Owen|Pablo|Pamela|Patricia|Patrick|Paul|Paula|Pedro|Peter|Philip|Phillip|Priya|Rachel|Rafael|Rahul|Ralph|Ramon|Randall|Randy|Raquel|Raul|Raymond|Rebecca|Regina|Ricardo|Richard|Rita|Robert|Roberto|Robin|Rocio|Rodrigo|Roger|Ronald|Rosa|Roy|Ruben|Russell|Ruth|Ryan|Sabrina|Salvador|Sam|Samantha|Samuel|Sandra|Santiago|Sara|Sarah|Savannah|Scott|Sean|Sebastian|Sergio|Shane|Shannon|Sharon|Shawn|Shirley|Silvia|Simon|Sofia|Sonia|Sophia|Sophie|Spencer|Stacey|Stanley|Stephanie|Stephen|Steve|Steven|Susan|Suzanne|Sydney|Sylvia|Tamara|Tamika|Tanya|Tara|Tariq|Teresa|Terrell|Terry|Theresa|Thomas|Tiffany|Tim|Timothy|Tina|Todd|Tom|Tony|Tracy|Travis|Trevor|Tyler|Valerie|Valentina|Vanessa|Veronica|Victor|Victoria|Vikram|Vincent|Virginia|Vivian|Walter|Wanda|Warren|Wayne|Wei|Wendy|Wesley|Whitney|William|Willie|Wyatt|Xavier|Yolanda|Yuki|Yvonne|Zachary|Zainab|Zoe)";

  const RULES = [
    {
      category: "PEM_PRIVATE_KEY",
      regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----[\s\S]+?-----END (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----/g,
      format: n => `<CLOAK_PEM_KEY_${padNum(n, 4)}>`
    },
    {
      category: "DB_CONN_SECRET",
      regex: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|mssql):\/\/[^\s"'<>]+:[^\s"'<>@]+@[^\s"'<>]+/g,
      format: n => `db://cloak_user:cloak_secret_${padNum(n, 4)}@db.cloak.local/app`
    },
    {
      category: "JWT_TOKEN",
      regex: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
      format: n => `eyJCLOAKTOKEN${padNum(n, 4)}.eyJpayload.sig`
    },
    {
      category: "API_KEY",
      regex: /\b(?:sk-(?:proj-|ant-|live-|test-|svcacct-)?[A-Za-z0-9_-]{20,}|(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{16,}|whsec_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z_-]{35}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{20,}|do[po]_v1_[a-f0-9]{40,}|sbp_[a-f0-9]{30,}|xox[baprs]-[A-Za-z0-9-]{16,}|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{20,}|hf_[A-Za-z0-9]{24,}|npm_[A-Za-z0-9]{24,}|pypi-[A-Za-z0-9_-]{32,})\b/g,
      format: n => `sk-cloak-mock-${padNum(n, 4)}`
    },
    {
      category: "AWS_ACCESS_KEY",
      regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
      format: n => `AKIA0000CLOAK${padNum(n, 7)}`
    },
    {
      category: "CONFIG_SECRET",
      regex: /\b(?:password|passwd|pwd|client_secret|api_secret|secret_key|private_key|access_token|refresh_token|auth_token|webhook_secret)[ \t]*[:=][ \t]*["']?([^\s"',;]{8,80})["']?/gi,
      captureGroup: 1,
      validate: s => !["true","false","null","none","changeme","required","optional"].includes(s.toLowerCase()),
      format: n => `cloak_secret_val_${padNum(n, 4)}`
    },
    {
      category: "EVM_PRIVATE_KEY",
      regex: /\b0x[a-fA-F0-9]{64}\b/g,
      format: n => `0x${"0".repeat(48)}0000CLOAKKEY${padNum(n, 4)}`
    },
    {
      category: "EVM_ADDRESS",
      regex: /\b0x[a-fA-F0-9]{40}\b/g,
      format: n => `0x0000000000000000000000000000000000${n.toString(16).padStart(6, "0")}`
    },
    {
      category: "BTC_ADDRESS",
      regex: /\b(?:bc1[ac-hj-np-z02-9]{25,59}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b/g,
      format: n => `bc1qcloak${padNum(n, 30)}`
    },
    {
      category: "IBAN",
      regex: /\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){3,7}(?:[ ]?[A-Z0-9]{1,4})?\b/g,
      validate: ibanValid,
      format: n => `DE00CLOAK${padNum(n, 13)}`
    },
    {
      category: "PAYMENT_CARD",
      regex: /\b(?:\d[ -]*?){13,19}\b/g,
      validate: luhnValid,
      format: n => `4000-0000-0000-${padNum(n, 4)}`
    },
    {
      category: "PAYMENT_CARD",
      regex: /\b(?:(?:4\d{3}|5[1-5]\d{2}|6011|65\d{2})[- ]\d{4}[- ]\d{4}[- ]\d{4}|3[47]\d{2}[- ]\d{6}[- ]\d{5})\b/g,
      format: n => `4000-0000-0000-${padNum(n, 4)}`
    },
    {
      category: "US_SSN",
      regex: /\b(?!000|666)\d{3}[- ](?!00)\d{2}[- ](?!0000)\d{4}\b/g,
      format: n => `900-00-${padNum(n, 4)}`
    },
    {
      category: "US_SSN",
      regex: /\b(?:SSN|Social Security(?: No\.?| Number|#)?|ITIN|TIN)[ \t#:=-]*(\d{9}|\d{3}[- ]\d{2}[- ]\d{4})\b/gi,
      captureGroup: 1,
      format: n => `900-00-${padNum(n, 4)}`
    },
    {
      category: "US_EIN",
      regex: /\b(?:EIN|FEIN|Employer ID|Tax ID|Federal Tax ID)[ \t#:=-]*(\d{2}-\d{7})\b/gi,
      captureGroup: 1,
      format: n => `99-000${padNum(n, 4)}`
    },
    {
      category: "ABA_ROUTING",
      regex: /\b(?:Routing|ABA|Transit)(?:[ \t]*(?:No\.?|Number|#))?[ \t#:=-]*(\d{9})\b/gi,
      captureGroup: 1,
      validate: abaValid,
      format: n => `ABA-CLOAK-${padNum(n, 4)}`
    },
    {
      category: "BANK_ACCOUNT",
      regex: /\b(?:Bank Account|Account|Acct|Checking|Savings)(?:[ \t]*(?:No\.?|Number|#))?[ \t#:=-]*((?=[A-Z0-9-]*\d)[A-Z0-9-]{6,20})\b/gi,
      captureGroup: 1,
      format: n => `ACCT-CLOAK-${padNum(n, 4)}`
    },
    {
      category: "COURT_CASE_ID",
      regex: /\b(?:[A-Z]-\d{2,4}-[A-Z]{2}-\d{4}-\d{3,7}|\d{1,2}:\d{2}-(?:cv|cr|bk|ap|mc|md)-\d{4,6}(?:-[A-Z]{2,5})?|\d{2,4}-(?:CV|CR|DR|PB|DM|FM|SC|TR|JV)-\d{3,7})\b/gi,
      format: n => `CASE-CLOAK-${padNum(n, 4)}`
    },
    {
      category: "MEDICAL_GOV_ID",
      regex: /\b(?:MRN|Medical Record|Patient ID|Chart|Accession|Rx|Prescription|Medicare|Medicaid|NPI|DEA|Passport|Driver(?:'s|s)? License|DL|State ID|Student ID|Employee ID|Badge|Docket|Case|Policy|Claim|Loan|Escrow)(?:[ \t]*(?:No\.?|Number|ID|#))?[ \t#:=-]*((?=[A-Z0-9-]*\d)[A-Z0-9][A-Z0-9-]{4,20})\b/gi,
      captureGroup: 1,
      format: n => `ID-CLOAK-${padNum(n, 4)}`
    },
    {
      category: "VEHICLE_VIN",
      regex: /\b[1-5JKLNSWZ][A-HJ-NPR-Z]{2}[A-HJ-NPR-Z0-9]{5}[0-9X][A-HJ-NPR-Z0-9][0-9]{6}\b/g,
      format: n => `1CLOAK${padNum(n, 11)}`
    },
    {
      category: "DATE_OF_BIRTH",
      regex: /\b(?:DOB|D\.O\.B\.|Date of Birth|Birth[ ]?Date|Born)[ \t#:=-]*(\d{1,2}[\/-]\d{1,2}[\/-]\d{2,4}|\d{4}-\d{2}-\d{2})\b/gi,
      captureGroup: 1,
      format: n => `DOB_Cloak_${padNum(n, 4)}`
    },
    {
      category: "EMAIL",
      regex: /\b[A-Za-z0-9._%+-]+@(?!cloak\.local\b)[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
      format: n => `user_${padNum(n, 4)}@cloak.local`
    },
    {
      category: "US_PHONE",
      regex: /(?:\+1[-.\s]?)?(?:\(\d{3}\)[-.\s]?|\d{3}[-.\s])\d{3}[-.\s]\d{4}\b/g,
      format: n => `(505) 000-${padNum(n, 4)}`
    },
    {
      category: "INTL_PHONE",
      regex: /\+(?!1\b)\d{1,3}[-.\s](?:\(?\d{1,4}\)?[-.\s]){2,4}\d{2,5}\b/g,
      format: n => `+1-505-000-${padNum(n, 4)}`
    },
    {
      category: "MAC_ADDRESS",
      regex: /\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b/g,
      format: n => `MAC_Cloak_${padNum(n, 4)}`
    },
    {
      category: "IPV4_ADDRESS",
      regex: /\b(?:\d{1,3}\.){3}\d{1,3}\b/g,
      validate: ipv4Valid,
      format: n => `IP_Cloak_${padNum(n, 4)}`
    },
    {
      category: "US_ADDRESS",
      regex: new RegExp("\\bP\\.?\\s*O\\.?\\s*Box[ \\t]+\\d{1,7}(?:,[ \\t]*[A-Z][A-Za-z .'-]{1,28},?[ \\t]+" + US_STATES_SRC + "(?:[ \\t]+\\d{5}(?:-\\d{4})?)?)?\\b", "gi"),
      format: n => `100 Cloak_Addr_${padNum(n, 4)}`
    },
    {
      category: "US_ADDRESS",
      regex: new RegExp("\\b\\d{1,6}[A-Za-z]?[ \\t]+[A-Z][A-Za-z0-9 .'-]{1,36}[ \\t]+(?:Street|St\\.?|Avenue|Ave\\.?|Road|Rd\\.?|Lane|Ln\\.?|Loop|Drive|Dr\\.?|Boulevard|Blvd\\.?|Court|Ct\\.?|Way|Place|Pl\\.?|Circle|Cir\\.?|Trail|Parkway|Pkwy\\.?|Highway|Hwy\\.?|Freeway|Fwy\\.?|Vista|Paseo|Camino|Terrace)(?:(?:,[ \\t]*|[ \\t]+)(?:Suite|Ste\\.?|Apt\\.?|Unit|#)[ \\t]*[A-Za-z0-9-]+)?(?:,[ \\t]*[A-Z][A-Za-z ]+,?[ \\t]+" + US_STATES_SRC + "(?:[ \\t]+\\d{5}(?:-\\d{4})?)?)?\\b", "g"),
      format: n => `100 Cloak_Addr_${padNum(n, 4)}`
    },
    {
      category: "US_ADDRESS",
      regex: new RegExp("\\b\\d{1,6}[A-Za-z]?[ \\t]+[A-Z][A-Za-z0-9 .'#-]{2,38},[ \\t]*[A-Z][A-Za-z]+(?:[ \\t]+[A-Z][A-Za-z]+){0,2},[ \\t]*" + US_STATES_SRC + "[ \\t]+\\d{5}(?:-\\d{4})?\\b", "g"),
      format: n => `100 Cloak_Addr_${padNum(n, 4)}`
    },
    {
      category: "COMPANY_ORG",
      regex: /\b([A-Z0-9][A-Za-z0-9&'’.-]*,?(?:[ \t]+(?:[A-Z0-9][A-Za-z0-9&'’.-]*,?|and|of|&)){0,7},?[ \t]+(?:LLC|L\.L\.C\.|Inc\.?|Incorporated|Corp\.?|Corporation|Ltd\.?|LLP|L\.L\.P\.|PLLC|P\.C\.|Tech Support|Medical Center|Law Firm|Law Group))(?=[,\s\[.;)]|$)/g,
      captureGroup: 1,
      format: n => `Company_Cloak_${padNum(n, 4)}`
    },
    {
      category: "NAMED_RECORD",
      regex: /\b(?:Patient|Client|Customer|Applicant|Employee|Student|Beneficiary|Account Holder|Printed Name|Full Name|Name|Signer|Witness|Attorney|Counsel|Plaintiff|Defendant|Prepared [Bb]y|Author|Physician|Provider|Doctor|Attn|Attention)[ \t]*:[ \t]*([A-Z][a-z]{1,22}(?:[ \t]+(?:[A-Z]\.?|Van|Von|De|Del|La|[A-Z][a-z'’-]{1,22})){1,3})\b/g,
      captureGroup: 1,
      validate: validPersonName,
      format: n => `Person_Cloak_${padNum(n, 4)}`
    },
    {
      category: "NAMED_RECORD",
      regex: /\b(?:Mr\.|Mrs\.|Ms\.|Miss|Dr\.|Prof\.|Hon\.|Judge)[ \t]+([A-Z][a-z'’-]{1,22}(?:[ \t]+(?:[A-Z]\.?|Van|Von|De|Del|[A-Z][a-z'’-]{1,22})){0,3})\b/g,
      captureGroup: 1,
      validate: s => !NON_SURNAME_STOPLIST.has(s.split(/\s+/).pop().toLowerCase()),
      format: n => `Person_Cloak_${padNum(n, 4)}`
    },
    {
      category: "NAMED_RECORD",
      regex: /\b((?:[A-Z]\.[ \t]+)?[A-Z][a-z]{1,20}(?:[ \t]+[A-Z]\.?)?(?:[ \t]+(?:Van|Von|De|Del|La))?[ \t]+[A-Z][a-z'’-]{1,22}),?[ \t]+(?:M\.?D\.?|D\.?O\.?|R\.?N\.?|N\.?P\.?|Ph\.?D\.?|Esq\.?|J\.?D\.?|CPA)\b/g,
      captureGroup: 1,
      validate: validPersonName,
      format: n => `Person_Cloak_${padNum(n, 4)}`
    },
    {
      category: "NAMED_RECORD",
      regex: new RegExp("\\b((?:[A-Z]\\.[ \\t]+)?" + GIVEN_NAMES_SRC + "(?:[ \\t]+[A-Z]\\.)?(?:[ \\t]+(?:Van|Von|De|Del|La))?[ \\t]+[A-Z][a-z'’-]{1,22})\\b", "g"),
      captureGroup: 1,
      validate: validPersonName,
      format: n => `Person_Cloak_${padNum(n, 4)}`
    }
  ];

  function escapeRe(s) {
    return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  }

  function issueToken(category, rawVal, formatter) {
    const cleanVal = rawVal.replace(/\s+/g, " ").trim();
    const key = `${category}:${cleanVal.toLowerCase()}`;
    if (rawToToken.has(key)) return rawToToken.get(key);
    const next = (seqByCat[category] || 0) + 1;
    seqByCat[category] = next;
    const tok = formatter(next);
    rawToToken.set(key, tok);
    tokenToRaw.set(tok, cleanVal);
    return tok;
  }

  function sanitizeTextSync(rawText) {
    if (!rawText || !autoProtect) return { sanitized: rawText, count: 0 };
    const candidates = [];
    let prio = 0;

    const sortedCustom = [...customTerms].sort((a, b) => b.term.length - a.term.length);
    for (const item of sortedCustom) {
      if (!item.term || isSynthetic(item.term)) continue;
      const re = new RegExp(escapeRe(item.term), "gi");
      let m;
      while ((m = re.exec(rawText)) !== null) {
        candidates.push({
          start: m.index,
          end: m.index + m[0].length,
          prio,
          category: item.category || "CUSTOM",
          rawVal: item.term,
          format: n => `${item.category || "CUSTOM"}_CLOAK_${padNum(n, 4)}`
        });
      }
      prio++;
    }

    for (const rule of RULES) {
      rule.regex.lastIndex = 0;
      let m;
      while ((m = rule.regex.exec(rawText)) !== null) {
        let start = m.index;
        let rawVal = m[0];
        if (rule.captureGroup && m[rule.captureGroup]) {
          const sub = m[rule.captureGroup];
          start = m.index + m[0].lastIndexOf(sub);
          rawVal = sub;
        }
        const end = start + rawVal.length;
        if (isSynthetic(rawVal)) continue;
        if (rule.validate && !rule.validate(rawVal)) continue;
        candidates.push({ start, end, prio, category: rule.category, rawVal, format: rule.format });
        if ((rule.category === "NAMED_RECORD" || rule.category === "COMPANY_ORG") && rawVal.trim().length >= 4) {
          const norm = rawVal.replace(/\s+/g, " ").trim();
          sessionDiscoveredEntities.set(norm.toLowerCase(), { raw: norm, category: rule.category, format: rule.format });
        }
      }
      prio++;
    }

    // Case-insensitive propagation across repeat mentions (including ALL-CAPS headers/captions)
    for (const ent of sessionDiscoveredEntities.values()) {
      prio++;
      const re = new RegExp("\\b" + escapeRe(ent.raw).replace(/\\ /g, "\\s+") + "\\b", "gi");
      let pm;
      while ((pm = re.exec(rawText)) !== null) {
        candidates.push({
          start: pm.index,
          end: pm.index + pm[0].length,
          prio,
          category: ent.category,
          rawVal: ent.raw,
          format: ent.format
        });
      }
    }

    if (candidates.length === 0) return { sanitized: rawText, count: 0 };

    candidates.sort((a, b) => (a.start - b.start) || ((b.end - b.start) - (a.end - a.start)) || (a.prio - b.prio));

    const accepted = [];
    let cursor = 0;
    for (const c of candidates) {
      if (c.start < cursor) continue;
      const token = issueToken(c.category, c.rawVal, c.format);
      accepted.push({ start: c.start, end: c.end, token });
      cursor = c.end;
    }

    let out = "";
    let last = 0;
    for (const a of accepted) {
      out += rawText.slice(last, a.start) + a.token;
      last = a.end;
    }
    out += rawText.slice(last);

    saveState();
    updatePillAppearance();

    try {
      if (typeof chrome !== "undefined" && chrome.runtime && chrome.runtime.sendMessage) {
        chrome.runtime.sendMessage({ type: "CLOAK_SYNC_SANITIZE", text: rawText }, () => {
          void chrome.runtime.lastError;
        });
      }
    } catch (_e) {}

    return { sanitized: out, count: accepted.length };
  }

  function rehydrateStringSync(str) {
    if (!str || tokenToRaw.size === 0) return { restored: str, swaps: 0 };
    if (
      !str.includes("Cloak_") &&
      !str.includes("_CLOAK_") &&
      !str.includes("-CLOAK-") &&
      !str.includes("CLOAK") &&
      !str.includes("@cloak.local") &&
      !str.includes(".cloak.local") &&
      !str.includes("sk-cloak-") &&
      !str.includes("cloak_secret_") &&
      !str.includes("bc1qcloak") &&
      !str.includes("900-00-") &&
      !str.includes("99-000") &&
      !str.includes("(505) 000-") &&
      !str.includes("+1-505-000-") &&
      !str.includes("4000-0000-0000-") &&
      !str.includes("0x000000000000")
    ) {
      return { restored: str, swaps: 0 };
    }
    const tokens = Array.from(tokenToRaw.keys()).sort((a, b) => b.length - a.length);
    let restored = str;
    let swaps = 0;
    for (const tok of tokens) {
      if (restored.includes(tok)) {
        const parts = restored.split(tok);
        swaps += parts.length - 1;
        restored = parts.join(tokenToRaw.get(tok));
      }
    }
    return { restored, swaps };
  }

  // -------------------------------------------------------------------------
  // Rich-Text Editor Helpers (Preserving Multi-Line Paragraphs!)
  // -------------------------------------------------------------------------
  function getWorkspaceActionCard(el) {
    if (!el) return null;
    let cur = el.nodeType === 3 ? el.parentElement : el;
    for (let depth = 0; depth < 9 && cur && cur !== document.body && cur !== document.documentElement; depth++, cur = cur.parentElement) {
      const tag = (cur.tagName || "").toLowerCase();
      if (tag === "main") break;
      const attrs = (
        (cur.getAttribute?.("data-test-id") || "") + " " +
        (cur.getAttribute?.("data-testid") || "") + " " +
        (cur.getAttribute?.("aria-label") || "") + " " +
        (cur.className && typeof cur.className === "string" ? cur.className : "")
      ).toLowerCase();
      if (
        attrs.includes("gmail") ||
        attrs.includes("workspace") ||
        attrs.includes("email-card") ||
        attrs.includes("compose-card") ||
        attrs.includes("calendar-card")
      ) {
        return cur;
      }
      const txt = cur.textContent || "";
      if (txt.length > 0 && txt.length < 4500) {
        const hasEmailHeaders = (txt.includes("To:") && txt.includes("Subject:")) || (txt.includes("Gmail") && txt.includes("Subject:"));
        const hasEmailStatus = txt.includes("Gmail") && (txt.includes("Email sent") || txt.includes("Saved a draft") || txt.includes("Send email"));
        if (hasEmailHeaders || hasEmailStatus) {
          return cur;
        }
      }
    }
    return null;
  }

  function isInsideChatHistoryTurn(el) {
    if (!el || !el.closest) return false;
    if (getWorkspaceActionCard(el)) return true;
    if (
      el.closest("model-response, message-content, user-query, [data-message-author-role], [data-testid*='conversation-turn-']") &&
      !el.closest("rich-textarea, .input-area-container, input-area-v2, #prompt-textarea")
    ) {
      return true;
    }
    const aria = ((el.getAttribute?.("aria-label") || "") + " " + (el.getAttribute?.("placeholder") || "")).toLowerCase();
    if (aria.includes("subject") || aria.includes("recipient") || aria.includes("email body") || aria === "to") {
      return true;
    }
    return false;
  }

  function getEditableHost(target) {
    if (!target) return null;
    const el = target.nodeType === 3 ? target.parentElement : target;
    if (!el) return null;
    if (el.tagName === "TEXTAREA" || el.tagName === "INPUT") {
      return isInsideChatHistoryTurn(el) ? null : el;
    }
    const ce = el.closest?.("[contenteditable='true']");
    if (ce && !isInsideChatHistoryTurn(ce)) return ce;
    return null;
  }

  function findActiveComposer() {
    const activeHost = getEditableHost(document.activeElement);
    if (activeHost) return activeHost;

    const explicitPromptSelectors = [
      "rich-textarea .ql-editor[contenteditable='true']",
      "input-area-v2 [contenteditable='true']",
      ".input-area-container [contenteditable='true']",
      "#prompt-textarea",
      "textarea[placeholder*='Ask' i]",
      "textarea[placeholder*='Message' i]",
      "[contenteditable='true'][aria-label*='Ask Gemini' i]",
      "[contenteditable='true'][aria-label*='prompt' i]",
      "[contenteditable='true'][data-placeholder*='Ask' i]"
    ];
    for (const sel of explicitPromptSelectors) {
      const found = document.querySelector(sel);
      if (found && !isInsideChatHistoryTurn(found)) return found;
    }

    const allEditables = Array.from(document.querySelectorAll("div[contenteditable='true'], textarea"));
    for (const cand of allEditables) {
      if (!isInsideChatHistoryTurn(cand)) return cand;
    }
    return null;
  }

  function findComposerBoundToButton(btn) {
    if (!btn || getWorkspaceActionCard(btn) || isInsideChatHistoryTurn(btn)) return null;
    let cur = btn.parentElement;
    for (let depth = 0; depth < 6 && cur && cur !== document.body; depth++, cur = cur.parentElement) {
      if (getWorkspaceActionCard(cur)) return null;
      const height = cur.offsetHeight || 0;
      if (height > 460) break;
      const localEditable = cur.querySelector?.("textarea, [contenteditable='true']");
      if (localEditable && !isInsideChatHistoryTurn(localEditable)) {
        return localEditable;
      }
    }
    return null;
  }

  function readEditorText(el) {
    if (!el) return "";
    if (el.tagName === "TEXTAREA" || el.tagName === "INPUT") return el.value || "";
    return el.innerText || el.textContent || "";
  }

  function insertMultilineIntoContentEditable(host, cleanText) {
    const lines = cleanText.split("\n");
    lines.forEach((line, idx) => {
      if (idx > 0) {
        if (!document.execCommand("insertParagraph")) {
          document.execCommand("insertLineBreak");
        }
      }
      if (line.length > 0) {
        document.execCommand("insertText", false, line);
      }
    });
  }

  function replaceEntireEditorText(el, nextText) {
    if (!el) return;
    const normalized = nextText.replace(/\r\n/g, "\n").replace(/\r/g, "\n");
    internalMutation = true;
    try {
      el.focus();
      if (el.tagName === "TEXTAREA" || el.tagName === "INPUT") {
        const setter = Object.getOwnPropertyDescriptor(window.HTMLTextAreaElement.prototype, "value")?.set;
        if (setter) setter.call(el, normalized);
        else el.value = normalized;
        el.dispatchEvent(new Event("input", { bubbles: true }));
        return;
      }

      const sel = window.getSelection();
      if (sel) {
        const range = document.createRange();
        range.selectNodeContents(el);
        sel.removeAllRanges();
        sel.addRange(range);
      }
      document.execCommand("delete");
      insertMultilineIntoContentEditable(el, normalized);
    } finally {
      internalMutation = false;
    }
  }

  function scrubComposerNow(explicitEl) {
    if (!autoProtect || internalMutation) return 0;
    const el = explicitEl !== undefined ? explicitEl : findActiveComposer();
    if (!el || isInsideChatHistoryTurn(el)) return 0;
    const raw = readEditorText(el);
    if (!raw || !raw.trim()) return 0;
    const res = sanitizeTextSync(raw);
    if (res.count > 0 && res.sanitized !== raw) {
      replaceEntireEditorText(el, res.sanitized);
      flashPillStatus(`Protected ${res.count} private detail${res.count === 1 ? "" : "s"}!`);
      return res.count;
    }
    return 0;
  }

  // -------------------------------------------------------------------------
  // 1. Multi-Line Aware Instant Paste Shield
  // -------------------------------------------------------------------------
  window.addEventListener(
    "paste",
    (e) => {
      if (!autoProtect || dispatchingCleanPaste) return;
      let rawTarget = e.target;
      if (rawTarget && rawTarget.nodeType === 3) rawTarget = rawTarget.parentElement;
      const host = getEditableHost(rawTarget);
      if (!host) return;

      const clipText = e.clipboardData?.getData("text/plain");
      if (!clipText) return;

      const normalizedClip = clipText.replace(/\r\n/g, "\n").replace(/\r/g, "\n");
      const res = sanitizeTextSync(normalizedClip);
      if (res.count > 0 && res.sanitized !== normalizedClip) {
        e.preventDefault();
        e.stopImmediatePropagation();

        if (host.tagName === "TEXTAREA" || host.tagName === "INPUT") {
          const start = host.selectionStart ?? host.value.length;
          const end = host.selectionEnd ?? host.value.length;
          const updated = host.value.slice(0, start) + res.sanitized + host.value.slice(end);
          replaceEntireEditorText(host, updated);
        } else {
          // Dispatch clean ClipboardEvent so Quill/ProseMirror build native multi-line <p> blocks
          const beforeText = readEditorText(host);
          let frameworkHandled = false;
          try {
            if (typeof DataTransfer !== "undefined" && typeof ClipboardEvent !== "undefined") {
              const dt = new DataTransfer();
              dt.setData("text/plain", res.sanitized);
              const cleanPaste = new ClipboardEvent("paste", {
                bubbles: true,
                cancelable: true,
                composed: true,
                clipboardData: dt
              });
              dispatchingCleanPaste = true;
              const notCancelled = (rawTarget || host).dispatchEvent(cleanPaste);
              dispatchingCleanPaste = false;
              if (!notCancelled && readEditorText(host) !== beforeText) {
                frameworkHandled = true;
              }
            }
          } catch (_err) {
            dispatchingCleanPaste = false;
          }

          if (!frameworkHandled) {
            insertMultilineIntoContentEditable(host, res.sanitized);
          }
        }
        flashPillStatus(`Hid ${res.count} private detail${res.count === 1 ? "" : "s"} on paste!`);
      }
    },
    true
  );

  // -------------------------------------------------------------------------
  // 2. Synchronous Enter & Send-Button Interception (Prompt-Bar Only!)
  // -------------------------------------------------------------------------
  window.addEventListener(
    "keydown",
    (e) => {
      if (!autoProtect) return;
      if (e.key === "Enter" && !e.shiftKey && !e.isComposing) {
        const host = getEditableHost(e.target);
        if (host) scrubComposerNow(host);
      }
    },
    true
  );

  function getBoundPromptComposerForSendClick(target) {
    if (!target || !target.closest) return null;
    const btn = target.closest("button, [role='button']");
    if (!btn || btn.id === "cloakvault-simple-pill") return null;
    if (getWorkspaceActionCard(btn) || isInsideChatHistoryTurn(btn)) return null;
    const label = (
      (btn.getAttribute("aria-label") || "") + " " +
      (btn.getAttribute("mattooltip") || "") + " " +
      (btn.getAttribute("data-testid") || "") + " " +
      (btn.className || "") + " " +
      (btn.textContent || "")
    ).toLowerCase();
    if (label.includes("email") || label.includes("gmail") || label.includes("confirm") || label.includes("approve")) {
      return null;
    }
    if (!(label.includes("send") || label.includes("submit") || btn.getAttribute("type") === "submit")) {
      return null;
    }
    return findComposerBoundToButton(btn);
  }

  window.addEventListener("pointerdown", (e) => {
    if (!autoProtect) return;
    const bound = getBoundPromptComposerForSendClick(e.target);
    if (bound) scrubComposerNow(bound);
  }, true);

  window.addEventListener("click", (e) => {
    if (!autoProtect) return;
    const bound = getBoundPromptComposerForSendClick(e.target);
    if (bound) scrubComposerNow(bound);
  }, true);

  // -------------------------------------------------------------------------
  // 2B. Clipboard & [Copy] Button Auto-Rehydration (v1.3.5)
  // -------------------------------------------------------------------------
  document.addEventListener("cloakvault:rehydrate-clip", () => {
    const root = document.documentElement;
    if (!root) return;
    const raw = root.getAttribute("data-cv-clip-in");
    if (!raw || !autoProtect || tokenToRaw.size === 0) return;
    const res = rehydrateStringSync(raw);
    if (res.swaps > 0 && res.restored !== raw) {
      root.setAttribute("data-cv-clip-out", res.restored);
      flashPillStatus(`Copied with ${res.swaps} real detail${res.swaps === 1 ? "" : "s"} restored!`);
    }
  });

  window.addEventListener(
    "copy",
    (e) => {
      if (!autoProtect || tokenToRaw.size === 0 || !e.clipboardData) return;
      const selText = window.getSelection?.()?.toString() || "";
      const active = document.activeElement;
      const hiddenVal =
        !selText && active && (active.tagName === "TEXTAREA" || active.tagName === "INPUT")
          ? active.value.slice(active.selectionStart || 0, active.selectionEnd || active.value.length)
          : "";
      const candidate = selText || hiddenVal;
      if (!candidate || candidate.length < 8) return;
      const res = rehydrateStringSync(candidate);
      if (res.swaps > 0 && res.restored !== candidate) {
        e.clipboardData.setData("text/plain", res.restored);
        e.preventDefault();
        flashPillStatus(`Copied with ${res.swaps} real detail${res.swaps === 1 ? "" : "s"} restored!`);
      }
    },
    true
  );

  // -------------------------------------------------------------------------
  // 3. Restore Tokens & Paint Soft Green Highlights (CSS.highlights)
  // -------------------------------------------------------------------------
  function warnOnServerEmailCard(card) {
    if (!card || card.querySelector?.(".cloakvault-server-send-warn")) return;
    const banner = document.createElement("div");
    banner.className = "cloakvault-server-send-warn";
    Object.assign(banner.style, {
      margin: "8px 0",
      padding: "8px 12px",
      borderRadius: "8px",
      background: "#fffbeb",
      border: "1px solid #f59e0b",
      color: "#92400e",
      fontSize: "12px",
      fontWeight: "600",
      lineHeight: "1.4"
    });
    banner.textContent = "CloakVault Warning: Gemini's server draft holds stand-in tokens (like Person_Cloak_0001). Pause Safe Mode before asking Gemini Agent to send emails on your behalf, or copy & paste into Gmail.";
    card.prepend?.(banner);
  }

  function isExcludedFromRehydrate(node) {
    const el = node.parentElement;
    if (!el) return true;
    if (
      el.closest("[contenteditable='true']") ||
      el.closest("textarea, input, script, style, noscript") ||
      el.closest("#cloakvault-simple-pill") ||
      el.closest(".cloakvault-server-send-warn") ||
      el.closest("nav, side-nav, mat-sidenav")
    ) {
      return true;
    }
    const wsCard = getWorkspaceActionCard(el);
    if (wsCard) {
      const val = node.nodeValue || "";
      if (val.length >= 8 && rehydrateStringSync(val).swaps > 0) {
        warnOnServerEmailCard(wsCard);
      }
      return true;
    }
    // Also do not rehydrate inside Gemini Agent draft-preview paragraphs right below "Saved a draft reply"
    const prevText = el.closest?.("div, section, article")?.textContent || "";
    if (prevText.length < 3000 && prevText.includes("Saved a draft") && prevText.includes("Subject:")) {
      const val = node.nodeValue || "";
      if (val.length >= 8 && rehydrateStringSync(val).swaps > 0) {
        warnOnServerEmailCard(el.closest("div, section, article"));
      }
      return true;
    }
    return false;
  }

  function restoreAndHighlightPage() {
    if (!document.body) return;
    ensureHighlightStyles();

    const supportsHighlightApi =
      typeof CSS !== "undefined" &&
      CSS.highlights &&
      typeof Highlight !== "undefined" &&
      typeof document.createRange === "function";

    if (!autoProtect || tokenToRaw.size === 0) {
      if (supportsHighlightApi) CSS.highlights.delete("cloakvault-restored");
      return;
    }

    const secretValues = Array.from(new Set(tokenToRaw.values()))
      .filter(v => v && v.length >= 3)
      .sort((a, b) => b.length - a.length);

    const highlightRanges = [];
    const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
    let textNode;

    while ((textNode = walker.nextNode())) {
      if (isExcludedFromRehydrate(textNode)) continue;
      let val = textNode.nodeValue;
      if (!val || val.length < 3) continue;

      // Step A: Swap any synthetic mock tokens back to real local secrets
      if (val.length >= 8) {
        const res = rehydrateStringSync(val);
        if (res.swaps > 0 && res.restored !== val) {
          val = res.restored;
          textNode.nodeValue = val;
        }
      }

      // Step B: Highlight every restored secret in soft emerald green
      if (supportsHighlightApi && highlightRanges.length < 400) {
        for (const secret of secretValues) {
          let searchFrom = 0;
          while (searchFrom < val.length) {
            const hit = val.indexOf(secret, searchFrom);
            if (hit === -1) break;
            const rng = document.createRange();
            rng.setStart(textNode, hit);
            rng.setEnd(textNode, hit + secret.length);
            highlightRanges.push(rng);
            searchFrom = hit + secret.length;
            if (highlightRanges.length >= 400) break;
          }
        }
      }
    }

    if (supportsHighlightApi) {
      if (highlightRanges.length > 0) {
        CSS.highlights.set("cloakvault-restored", new Highlight(...highlightRanges));
      } else {
        CSS.highlights.delete("cloakvault-restored");
      }
    }
  }

  // -------------------------------------------------------------------------
  // 4. Floating Status Pill
  // -------------------------------------------------------------------------
  let pillBtn = null;
  let pillDot = null;
  let pillLabel = null;
  let flashTimer = null;

  function defaultPillText() {
    if (!autoProtect) return "Safe Mode: Paused";
    const count = tokenToRaw.size;
    return count > 0 ? `Safe Mode: ON (${count} protected)` : "Safe Mode: ON";
  }

  function updatePillAppearance() {
    if (!pillBtn || !pillDot || !pillLabel) return;
    if (autoProtect) {
      pillDot.style.background = "#10b981";
      pillBtn.style.color = "#065f46";
      pillBtn.style.borderColor = "#6ee7b7";
      pillBtn.style.background = "#ffffff";
      pillLabel.textContent = defaultPillText();
    } else {
      pillDot.style.background = "#f59e0b";
      pillBtn.style.color = "#92400e";
      pillBtn.style.borderColor = "#fcd34d";
      pillBtn.style.background = "#fffbeb";
      pillLabel.textContent = "Safe Mode: Paused";
    }
  }

  function flashPillStatus(msg) {
    if (!pillLabel || !pillBtn) return;
    if (flashTimer) clearTimeout(flashTimer);
    pillLabel.textContent = msg;
    pillBtn.style.background = "#dcfce7";
    flashTimer = setTimeout(() => {
      updatePillAppearance();
    }, 2800);
  }

  function mountPill() {
    if (!document.body || document.getElementById("cloakvault-simple-pill")) return;
    pillBtn = document.createElement("button");
    pillBtn.id = "cloakvault-simple-pill";
    pillBtn.type = "button";
    pillBtn.title = "Green underlined words on this page were hidden from the AI and restored only on your screen.";
    Object.assign(pillBtn.style, {
      position: "fixed",
      bottom: "18px",
      right: "18px",
      zIndex: "2147483647",
      display: "flex",
      alignItems: "center",
      gap: "8px",
      padding: "8px 14px",
      borderRadius: "999px",
      background: "#ffffff",
      color: "#065f46",
      border: "1.5px solid #6ee7b7",
      boxShadow: "0 6px 20px rgba(15, 23, 42, 0.14)",
      fontFamily: "system-ui, -apple-system, sans-serif",
      fontSize: "13px",
      fontWeight: "600",
      cursor: "pointer"
    });

    pillDot = document.createElement("span");
    Object.assign(pillDot.style, {
      width: "9px",
      height: "9px",
      borderRadius: "999px",
      background: "#10b981"
    });

    pillLabel = document.createElement("span");
    pillLabel.textContent = defaultPillText();

    pillBtn.addEventListener("click", () => {
      autoProtect = !autoProtect;
      saveState();
      updatePillAppearance();
      if (autoProtect) scrubComposerNow();
      restoreAndHighlightPage();
    });

    pillBtn.append(pillDot, pillLabel);
    document.body.appendChild(pillBtn);
    updatePillAppearance();
  }

  loadState();

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", () => {
      mountPill();
      restoreAndHighlightPage();
    });
  } else {
    mountPill();
    restoreAndHighlightPage();
  }

  setInterval(() => {
    mountPill();
    restoreAndHighlightPage();
  }, 750);
})();
