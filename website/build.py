#!/usr/bin/env python3
"""Generates the static site for https://cypherpunk.today/routstr-confidential/
index.html (en), sk/ cs/ de/ es/ index.html and style.css. Standard library only: python3 website/build.py
Copy is ours and may contain HTML; nothing here comes from the network.

The web server lets browsers keep .css, .js, .png and .jpg for ten years, so every such file is linked
with a ?v= taken from its content (asset()). Edit CSS below, never style.css.

img/og-<lang>.jpg (link previews) are 1200x630 browser screenshots of the top of each page, with .langs, .btns
and .wire small hidden; take them again when a headline or the diagram changes. fonts/archivo-680.woff2 is Archivo (OFL, fonts/OFL.txt), one
instance (width 112, weight 680), cut to Latin and Latin Extended-A."""
import re
import sys
from hashlib import sha256
from html import escape as e
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parent
SITE = "https://cypherpunk.today/routstr-confidential/"
NPROFILE = "nprofile1qqst8jx6kdxhevey9e8pphgeu54s69jh6c42ggj8e2lx2pwsjlfudrspr3mhxue69uhkummnw3ezucmewp5x2unsw4hxktn5dajxz7gpzemhxue69uhhyetvv9ujuurjd9kkzmpwdejhgkwj5jy"
NIP05 = "routstr-confidential@cypherpunk.today"
LN = "routstr-confidential@pay.cypherpunk.today"
REPO = "https://github.com/jooray/routstr-confidential"
BLOB = REPO + "/blob/main/"
CLAIMS = BLOB + "docs/SECURITY-CLAIMS.md"
PWA = "https://jooray.github.io/routstr-confidential-pwa/"
NODE = "https://routstr.cypherpunk.today"
LINKS = dict(
    claims=CLAIMS, node=NODE, pwa=PWA, test=PWA + "testing/", formal=REPO + "/tree/main/formal",
    client=BLOB + "docs/SETUP.md#1-client-only-use-an-existing-node", run=BLOB + "docs/SETUP.md#2-running-a-node")
PRS = [("routstr-core#855", "https://github.com/Routstr/routstr-core/pull/855"),
       ("routstr-sdk#112", "https://github.com/Routstr/routstr-sdk/pull/112"),
       ("routstrd#155", "https://github.com/Routstr/routstrd/pull/155")]
LANGS = [("en", "English"), ("sk", "Slovenčina"), ("cs", "Čeština"), ("de", "Deutsch"), ("es", "Español")]
CHECKOUT = "https://hackyourself.io/support/s/routstr-confidential"

B = "https://juraj.bednar.io"
UP = B + "/wp-content/uploads/2026/10/"
POST_INTRO = ("en", "Confidential inference on Routstr without trusted hardware", "2026-10-10",
              B + "/en/blog-en/2026/10/10/confidential-inference-on-routstr-without-trusted-hardware/")
POST_MAGIC = ("en", "Seven magic tricks inside one AI request", "2026-10-12",
              B + "/en/blog-en/2026/10/12/seven-magic-tricks-inside-one-ai-request/")
POST_MAGIC_SK = ("sk", "Sedem kúzelníckych trikov v jednej AI požiadavke", "2026-10-12",
                 B + "/blog/2026/10/12/sedem-kuzelnickych-trikov-v-jednej-ai-poziadavke/")
GUIDE = ("en", "How routstr confidential mode works: a programmer’s guide", "PDF", UP + "routstr-confidential-for-programmers.pdf")
GUIDE_SK = ("sk", "Ako funguje dôverný režim routstr: príručka pre programátorov", "PDF", UP + "routstr-confidential-pre-programatorov.pdf")
PAPER = ("en", "Paper", "PDF", BLOB + "paper/paper.pdf")
SPEC = ("en", "Protocol v3", "GitHub", BLOB + "PROTOCOL-V3.md")
# the video has a Slovak and an English edition, each embedded in its blog post
VIDEO = dict(sk=("1235021230", POST_MAGIC_SK), en=("1235021232", POST_MAGIC))

T = {}
T["en"] = dict(
    locale="en_US", lang_label="Language", skip="Skip to content",
    title="Routstr Confidential: AI inference the Routstr node cannot read",
    desc="A Routstr node serves an LLM request without seeing the prompt or the response, and you never receive its provider API key. Two-party TLS key schedule, zero-knowledge proofs, no trusted hardware.",
    h1="A Routstr node can serve your prompt without seeing it.",
    sub="Confidential inference for Routstr, the decentralized LLM marketplace paid with Cashu. The node passes your prompt and the answer along encrypted. You never receive the provider API key it pays with.",
    b_pwa="Try the demo app", b_repo="Source on GitHub",
    exp="Experimental, with no external security review so far. Use small amounts. <a href=\"#limits\">What is not solved</a>",
    wire_cap="Who can read what on one connection",
    who=("You", "Routstr node", "AI provider"),
    key="TLS key held by {0} and {1}", kn=("you", "the node", "the provider"),
    wire=[("The node’s API key", ("never sees it", "writes it", "reads it")),
          ("Your prompt", ("writes it", "sees ciphertext", "reads it")),
          ("The answer", ("reads it", "sees ciphertext", "writes it")),
          ("Usage, for the bill", ("reads it", "gets it from you, with a proof", "writes it"))],
    wire_note="The node also sees the provider, the model, the timing and the sizes.",
    what_h="What it is",
    what_p=["Routstr nodes resell access to AI providers such as Venice and get paid in Cashu. Normally the node sees every prompt and answer, and you have to trust it to run the model you asked for. Routstr Confidential changes that for the requests where you ask for it.",
            "It is a software upgrade of the node and of routstrd, the client daemon. You need no special hardware and no new account."],
    how_h="How it works",
    how=[("You talk to the provider, through the node", "Your client is the TLS 1.3 client of the provider. The node relays the encrypted records and writes only one record itself: the one that carries its API key."),
         ("The TLS keys are computed jointly", "Client and node compute the TLS key schedule together, in a two-party computation. The node ends up with the key for that one record. Of the two, only your client gets the keys for your prompt and the answer."),
         ("Proofs pin what each side may write", "A zero-knowledge proof shows you that the node’s record matches a published template. Another shows the node that the end of your request names the agreed model and token limit. Until that one passes, the node holds your request back."),
         ("The bill uses the provider’s own numbers", "Your client discloses the usage the provider reported, with a proof, and the node charges at the rates it signed beforehand.")],
    how_note="Opening a connection downloads about 16 MB. Where the node offers HTTP/2, your next requests reuse the connection.",
    sec_h="What is not solved",
    sec=[("What others still see",
          ["The node sees which provider and model you use and when, how long a request is, and which requests share a connection.",
           "It also sees the size of each streamed chunk, which can leak part of an answer.",
           "The provider reads your prompt, as it always does. It can also tell that requests on one connection come from one client."]),
         ("What a dishonest node can do",
          ["It can refuse service, or keep money after a failed request. Only its reputation covers that.",
           "At the start of a connection it could write extra records you do not see. They carry none of your content, but they could change how the provider handles it. Over HTTP/1.1 they could even put the node’s own request in place of yours.",
           "It could learn at most 3 bits per connection about single-use values. The argument for that limit is not yet a proof."]),
         ("What is still unreviewed",
          ["The two-party computation, the HTTP/2 rules and the proofs are new. They have no published security proof and have had no external review.",
           "There are <a href=\"{formal}\">formal models</a> of the protocol in Lean 4 and TLA+. They check its rules and take the cryptographic parts as given."])],
    sec_more="Each claim, and whether it is proven, argued or assumed: <a href=\"{claims}\">security claims</a>.",
    faq_h="Three common objections",
    faq=[("Can the node change my tool calls, system prompt or messages?", "No. Your request is encrypted with keys the node does not have; if it changed one byte, the provider would reject the request. Your client also checks every part of the answer, so a modified answer is detected and discarded."),
         ("Can the node swap the model for a cheaper one, or bill me for a dearer one?", "Not in your request. The model name and token limit sit at its end, encrypted, and the node holds it back until your client has proven that those parts are what was agreed. The bill is the provider’s own usage report at the rates the node signed. Two gaps remain: after a failed request the node may keep the reserved amount, and a dishonest node could write the extra records described above."),
         ("Can the node read my prompts and responses?", "No, it handles only ciphertext, and your keys never leave your machine. It still sees metadata such as provider, model, timing and sizes.")],
    try_h="Try it",
    ways=[("In the browser", "The <a href=\"{pwa}\">demo app</a> runs the whole client in a web page. Fund it with Lightning or a Cashu token and chat. The <a href=\"{test}\">testing guide</a> says what to check."),
          ("With your own tools", "routstrd gives your apps a local OpenAI API. Build it from the branches and use the live node <a href=\"{node}\">routstr.cypherpunk.today</a>: <a href=\"{client}\">client setup</a>."),
          ("On your own node", "A node needs the confidential branch and a sidecar process next to it: <a href=\"{run}\">running a node</a>.")],
    prs_p="The code is proposed to Routstr in three pull requests, not yet merged:",
    vid_h="The protocol as a magic show",
    vid_p="Seven tricks, one AI request. 35 minutes, illustrated.",
    vid_play="Play the video", vid_note="It loads from Vimeo when you press play. Also in the <a href=\"{post}\">blog post</a>.",
    read_h="Read more", paper="The paper", spec="The specification, protocol v3", in_en="", in_sk="",
    nostr_h="News on Nostr",
    nostr_p="The project posts on Nostr, an open network no company owns. Your browser loads the posts straight from relays, and pictures from wherever they are hosted. This page sets no cookies.",
    nostr_prof="Profile on njump.me", zaps="Zaps",
    sup_h="Support the project", sup_p="Routstr Confidential is free and open source. Pick an amount and pay on the next page.", sup_cur="Currency",
    showcase="More projects", author="By <a href=\"https://juraj.bednar.io/en/\">Juraj Bednar</a>",
)
T["sk"] = dict(
    locale="sk_SK", lang_label="Jazyk", skip="Preskočiť na obsah",
    title="Routstr Confidential: AI inferencia, ktorú uzol Routstr nevie prečítať",
    desc="Uzol Routstr vybaví požiadavku na LLM bez toho, aby videl prompt alebo odpoveď, a vy nikdy nedostanete jeho API kľúč k poskytovateľovi. Dvojstranný výpočet TLS kľúčov, dôkazy s nulovou znalosťou, bez dôveryhodného hardvéru.",
    h1="Uzol Routstr môže vybaviť váš prompt bez toho, aby ho videl.",
    sub="Dôverná inferencia pre Routstr, decentralizovaný trh s LLM, na ktorom sa platí cez Cashu. Uzol prenáša prompt aj odpoveď zašifrované. API kľúč, ktorým platí poskytovateľovi, nikdy nedostanete.",
    b_pwa="Vyskúšať demo aplikáciu", b_repo="Zdrojový kód na GitHube",
    exp="Experimentálne, zatiaľ bez externého bezpečnostného posúdenia. Používajte malé sumy. <a href=\"#limits\">Čo nie je vyriešené</a>",
    wire_cap="Kto môže čo čítať na jednom spojení",
    who=("Vy", "Uzol Routstr", "Poskytovateľ AI"),
    key="Kľúč TLS majú {0} a {1}", kn=("váš klient", "uzol", "poskytovateľ"),
    wire=[("API kľúč uzla", ("nikdy ho nevidíte", "zapíše ho", "číta ho")),
          ("Váš prompt", ("napíšete ho", "vidí šifrovaný text", "číta ho")),
          ("Odpoveď", ("čítate ju", "vidí šifrovaný text", "napíše ju")),
          ("Spotreba na vyúčtovanie", ("čítate ju", "dostane ju od vás s dôkazom", "napíše ju"))],
    wire_note="Uzol vidí aj poskytovateľa, model, čas a veľkosti.",
    what_h="Čo to je",
    what_p=["Uzly Routstr predávajú ďalej prístup k AI poskytovateľom, napríklad k Venice, a platí sa im cez Cashu. Bežne uzol vidí každý prompt aj odpoveď a musíte mu veriť, že spustil model, ktorý ste chceli. Routstr Confidential to mení pri požiadavkách, pri ktorých o to požiadate.",
            "Je to softvérová aktualizácia uzla a klientskeho démona routstrd. Nepotrebujete špeciálny hardvér ani nový účet."],
    how_h="Ako to funguje",
    how=[("S poskytovateľom hovoríte cez uzol", "Váš klient je TLS 1.3 klientom poskytovateľa. Uzol prenáša zašifrované záznamy a sám zapíše jediný: ten, ktorý nesie jeho API kľúč."),
         ("Kľúče TLS sa počítajú spoločne", "Klient a uzol počítajú kľúče TLS spolu, dvojstranným výpočtom. Uzol z neho dostane kľúč k tomu jedinému záznamu. Kľúče k promptu a odpovedi dostane z tejto dvojice iba váš klient."),
         ("Dôkazy určujú, čo smie kto zapísať", "Dôkaz s nulovou znalosťou vám ukáže, že záznam uzla zodpovedá zverejnenej šablóne. Druhý dôkaz ukáže uzlu, že koniec vašej požiadavky uvádza dohodnutý model a limit tokenov. Kým neprejde, uzol požiadavku zadržiava."),
         ("Účtuje sa podľa čísel poskytovateľa", "Klient odhalí spotrebu, ktorú nahlásil poskytovateľ, spolu s dôkazom a uzol ju vyúčtuje podľa sadzieb, ktoré vopred podpísal.")],
    how_note="Pri otvorení spojenia sa stiahne asi 16 MB. Ak uzol ponúka HTTP/2, ďalšie požiadavky idú tým istým spojením.",
    sec_h="Čo nie je vyriešené",
    sec=[("Čo stále vidia ostatní",
          ["Uzol vidí, ktorého poskytovateľa a model používate a kedy, aká dlhá je požiadavka a ktoré požiadavky idú tým istým spojením.",
           "Vidí aj veľkosť každého streamovaného kúska, a tá môže prezradiť časť odpovede.",
           "Poskytovateľ prompt číta, tak ako vždy. Vie tiež, že požiadavky na jednom spojení posiela jeden klient."]),
         ("Čo môže urobiť nepoctivý uzol",
          ["Môže odmietnuť službu alebo si po zlyhanej požiadavke nechať peniaze. Proti tomu stojí len jeho reputácia.",
           "Na začiatku spojenia by mohol zapísať ďalšie záznamy, ktoré neuvidíte. Váš obsah nenesú, ale mohli by zmeniť, ako s ním poskytovateľ naloží. Pri HTTP/1.1 by dokonca mohli vašu požiadavku nahradiť požiadavkou uzla.",
           "O jednorazových hodnotách by sa mohol dozvedieť najviac 3 bity na spojenie. Argument, o ktorý sa táto hranica opiera, zatiaľ nie je dôkaz."]),
         ("Čo ešte neprešlo posúdením",
          ["Dvojstranný výpočet, pravidlá pre HTTP/2 a dôkazy sú nové. Nemajú publikovaný bezpečnostný dôkaz a nikto zvonka ich neposúdil.",
           "Protokol má <a href=\"{formal}\">formálne modely</a> v Lean 4 a TLA+. Overujú jeho pravidlá a kryptografické časti berú ako dané."])],
    sec_more="Všetky tvrdenia a pri každom to, či je dokázané, odôvodnené alebo predpokladané: <a href=\"{claims}\">bezpečnostné tvrdenia</a> (anglicky).",
    faq_h="Tri časté námietky",
    faq=[("Môže uzol zmeniť moje volania nástrojov, systémový prompt alebo správy?", "Nie. Požiadavka je zašifrovaná kľúčmi, ktoré uzol nemá. Keby v nej zmenil jediný bajt, poskytovateľ by ju odmietol. Klient navyše kontroluje každú časť odpovede, takže zmenenú odpoveď odhalí a zahodí."),
         ("Môže uzol vymeniť model za lacnejší alebo mi účtovať drahší?", "Vo vašej požiadavke nie. Názov modelu a limit tokenov sú na jej konci, zašifrované, a uzol ju zadržiava, kým klient nedokáže, že tieto časti zodpovedajú dohode. Účtuje sa spotreba, ktorú nahlásil poskytovateľ, podľa sadzieb podpísaných uzlom. Zostávajú dve slabé miesta: po zlyhanej požiadavke si uzol môže nechať rezervovanú sumu a nepoctivý uzol by mohol zapísať ďalšie záznamy opísané vyššie."),
         ("Môže uzol čítať moje prompty a odpovede?", "Nie, prechádza cez neho iba šifrovaný text a vaše kľúče nikdy neopustia váš počítač. Vidí však metadáta: poskytovateľa, model, čas a veľkosti.")],
    try_h="Vyskúšajte si to",
    ways=[("V prehliadači", "V <a href=\"{pwa}\">demo aplikácii</a> beží celý klient priamo na webovej stránke. Nabijete ju cez Lightning alebo Cashu tokenom a môžete chatovať. Čo si pri tom všímať, opisuje <a href=\"{test}\">návod na testovanie</a> (anglicky)."),
          ("S vlastnými nástrojmi", "routstrd dá vašim aplikáciám lokálne OpenAI API. Zostavíte ho z našich vetiev a pripojíte na živý uzol <a href=\"{node}\">routstr.cypherpunk.today</a>: <a href=\"{client}\">nastavenie klienta</a> (anglicky)."),
          ("Na vlastnom uzle", "Uzol potrebuje vetvu s dôverným režimom a vedľa seba proces sidecar: <a href=\"{run}\">prevádzka uzla</a> (anglicky).")],
    prs_p="Kód sme navrhli do Routstr v troch pull requestoch, zatiaľ nie sú zlúčené:",
    vid_h="Protokol ako kúzelnícke predstavenie",
    vid_p="Sedem trikov v jednej AI požiadavke. 39 minút, s ilustráciami.",
    vid_play="Prehrať video", vid_note="Načíta sa z Vimea, až keď stlačíte prehrávanie. Nájdete ho aj v <a href=\"{post}\">blogovom článku</a>.",
    read_h="Na čítanie", paper="Odborný článok o protokole", spec="Špecifikácia protokolu v3", in_en="anglicky", in_sk="",
    nostr_h="Novinky na Nostri",
    nostr_p="Projekt píše na Nostr, otvorenú sieť, ktorá nepatrí žiadnej firme. Prehliadač načíta príspevky priamo z relayov a obrázky odtiaľ, kde sú uložené. Táto stránka nenastavuje cookies.",
    nostr_prof="Profil na njump.me", zaps="Zapy",
    sup_h="Podporte projekt", sup_p="Routstr Confidential je zadarmo a open source. Vyberte si sumu, zaplatíte na ďalšej stránke.", sup_cur="Mena",
    showcase="Ďalšie projekty", author="Autor: <a href=\"https://juraj.bednar.io/\">Juraj Bednár</a>",
)
T["cs"] = dict(
    locale="cs_CZ", lang_label="Jazyk", skip="Přeskočit na obsah",
    title="Routstr Confidential: AI inference, kterou uzel Routstr neumí přečíst",
    desc="Uzel Routstr vyřídí požadavek na LLM, aniž by viděl prompt nebo odpověď, a vy nikdy nedostanete jeho API klíč k poskytovateli. Dvoustranný výpočet TLS klíčů, důkazy s nulovou znalostí, bez důvěryhodného hardwaru.",
    h1="Uzel Routstr může vyřídit váš prompt, aniž by ho viděl.",
    sub="Důvěrná inference pro Routstr, decentralizovaný trh s LLM, na kterém se platí přes Cashu. Uzel přenáší prompt i odpověď zašifrované. API klíč, kterým platí poskytovateli, nikdy nedostanete.",
    b_pwa="Vyzkoušet demo aplikaci", b_repo="Zdrojový kód na GitHubu",
    exp="Experimentální, zatím bez externího bezpečnostního posouzení. Používejte malé částky. <a href=\"#limits\">Co není vyřešeno</a>",
    wire_cap="Kdo může co číst na jednom spojení",
    who=("Vy", "Uzel Routstr", "Poskytovatel AI"),
    key="Klíč TLS mají {0} a {1}", kn=("váš klient", "uzel", "poskytovatel"),
    wire=[("API klíč uzlu", ("nikdy ho nevidíte", "zapíše ho", "čte ho")),
          ("Váš prompt", ("napíšete ho", "vidí šifrovaný text", "čte ho")),
          ("Odpověď", ("čtete ji", "vidí šifrovaný text", "napíše ji")),
          ("Spotřeba pro vyúčtování", ("čtete ji", "dostane ji od vás s důkazem", "napíše ji"))],
    wire_note="Uzel vidí také poskytovatele, model, čas a velikosti.",
    what_h="Co to je",
    what_p=["Uzly Routstr přeprodávají přístup k AI poskytovatelům, například k Venice, a platí se jim přes Cashu. Běžně uzel vidí každý prompt i odpověď a musíte mu věřit, že spustil model, který jste chtěli. Routstr Confidential to mění u požadavků, u kterých o to požádáte.",
            "Je to softwarová aktualizace uzlu a klientského démona routstrd. Nepotřebujete speciální hardware ani nový účet."],
    how_h="Jak to funguje",
    how=[("S poskytovatelem mluvíte přes uzel", "Váš klient je TLS 1.3 klientem poskytovatele. Uzel přenáší zašifrované záznamy a sám zapíše jediný: ten, který nese jeho API klíč."),
         ("Klíče TLS se počítají společně", "Klient a uzel počítají klíče TLS spolu, dvoustranným výpočtem. Uzel z něj dostane klíč k tomu jedinému záznamu. Klíče k promptu a odpovědi dostane z této dvojice jen váš klient."),
         ("Důkazy určují, co smí kdo zapsat", "Důkaz s nulovou znalostí vám ukáže, že záznam uzlu odpovídá zveřejněné šabloně. Druhý důkaz ukáže uzlu, že konec vašeho požadavku uvádí dohodnutý model a limit tokenů. Dokud neprojde, uzel požadavek zadržuje."),
         ("Účtuje se podle čísel poskytovatele", "Klient odhalí spotřebu, kterou nahlásil poskytovatel, spolu s důkazem a uzel ji vyúčtuje podle sazeb, které předem podepsal.")],
    how_note="Při otevření spojení se stáhne asi 16 MB. Pokud uzel nabízí HTTP/2, další požadavky jdou stejným spojením.",
    sec_h="Co není vyřešeno",
    sec=[("Co stále vidí ostatní",
          ["Uzel vidí, kterého poskytovatele a model používáte a kdy, jak dlouhý je požadavek a které požadavky jdou stejným spojením.",
           "Vidí i velikost každého streamovaného kousku, a ta může prozradit část odpovědi.",
           "Poskytovatel prompt čte, tak jako vždy. Ví také, že požadavky na jednom spojení posílá jeden klient."]),
         ("Co může udělat nepoctivý uzel",
          ["Může odmítnout službu nebo si po selhaném požadavku nechat peníze. Proti tomu stojí jen jeho reputace.",
           "Na začátku spojení by mohl zapsat další záznamy, které neuvidíte. Váš obsah nenesou, ale mohly by změnit, jak s ním poskytovatel naloží. U HTTP/1.1 by dokonce mohly váš požadavek nahradit požadavkem uzlu.",
           "O jednorázových hodnotách by se mohl dozvědět nejvýše 3 bity na spojení. Argument, o který se tato hranice opírá, zatím není důkaz."]),
         ("Co ještě neprošlo posouzením",
          ["Dvoustranný výpočet, pravidla pro HTTP/2 a důkazy jsou nové. Nemají publikovaný bezpečnostní důkaz a nikdo zvenčí je neposoudil.",
           "Protokol má <a href=\"{formal}\">formální modely</a> v Lean 4 a TLA+. Ověřují jeho pravidla a kryptografické části berou jako dané."])],
    sec_more="Všechna tvrzení a u každého to, zda je dokázané, zdůvodněné nebo předpokládané: <a href=\"{claims}\">bezpečnostní tvrzení</a> (anglicky).",
    faq_h="Tři časté námitky",
    faq=[("Může uzel změnit moje volání nástrojů, systémový prompt nebo zprávy?", "Ne. Požadavek je zašifrovaný klíči, které uzel nemá. Kdyby v něm změnil jediný bajt, poskytovatel by ho odmítl. Klient navíc kontroluje každou část odpovědi, takže změněnou odpověď odhalí a zahodí."),
         ("Může uzel vyměnit model za levnější nebo mi účtovat dražší?", "Ve vašem požadavku ne. Název modelu a limit tokenů jsou na jeho konci, zašifrované, a uzel ho zadržuje, dokud klient nedokáže, že tyto části odpovídají dohodě. Účtuje se spotřeba, kterou nahlásil poskytovatel, podle sazeb podepsaných uzlem. Zůstávají dvě slabá místa: po selhaném požadavku si uzel může nechat rezervovanou částku a nepoctivý uzel by mohl zapsat další záznamy popsané výše."),
         ("Může uzel číst moje prompty a odpovědi?", "Ne, prochází přes něj jen šifrovaný text a vaše klíče nikdy neopustí váš počítač. Vidí ale metadata: poskytovatele, model, čas a velikosti.")],
    try_h="Vyzkoušejte si to",
    ways=[("V prohlížeči", "V <a href=\"{pwa}\">demo aplikaci</a> běží celý klient přímo na webové stránce. Nabijete ji přes Lightning nebo Cashu tokenem a můžete chatovat. Čeho si přitom všímat, popisuje <a href=\"{test}\">návod k testování</a> (anglicky)."),
          ("S vlastními nástroji", "routstrd dá vašim aplikacím lokální OpenAI API. Sestavíte ho z našich větví a připojíte k živému uzlu <a href=\"{node}\">routstr.cypherpunk.today</a>: <a href=\"{client}\">nastavení klienta</a> (anglicky)."),
          ("Na vlastním uzlu", "Uzel potřebuje větev s důvěrným režimem a vedle sebe proces sidecar: <a href=\"{run}\">provoz uzlu</a> (anglicky).")],
    prs_p="Kód jsme navrhli do Routstr ve třech pull requestech, zatím nejsou sloučené:",
    vid_h="Protokol jako kouzelnické představení",
    vid_p="Sedm triků v jednom AI požadavku. 39 minut, s ilustracemi, slovensky.",
    vid_play="Přehrát video", vid_note="Načte se z Vimea, až když stisknete přehrávání. Najdete ho i ve <a href=\"{post}\">slovenském blogovém článku</a>.",
    read_h="Ke čtení", paper="Odborný článek o protokolu", spec="Specifikace protokolu v3", in_en="anglicky", in_sk="slovensky",
    nostr_h="Novinky na Nostru",
    nostr_p="Projekt píše na Nostr, otevřenou síť, která nepatří žádné firmě. Prohlížeč načte příspěvky přímo z relayů a obrázky odtud, kde jsou uložené. Tato stránka nenastavuje cookies.",
    nostr_prof="Profil na njump.me", zaps="Zapy",
    sup_h="Podpořte projekt", sup_p="Routstr Confidential je zdarma a open source. Vyberte si částku, zaplatíte na další stránce.", sup_cur="Měna",
    showcase="Další projekty", author="Autor: <a href=\"https://juraj.bednar.io/en/\">Juraj Bednár</a>",
)
T["de"] = dict(
    locale="de_DE", lang_label="Sprache", skip="Zum Inhalt springen",
    title="Routstr Confidential: KI-Inferenz, die der Routstr-Node nicht lesen kann",
    desc="Ein Routstr-Node bearbeitet eine LLM-Anfrage, ohne Prompt oder Antwort zu sehen, und Sie erhalten nie seinen API-Schlüssel für den Anbieter. Zwei-Parteien-Berechnung der TLS-Schlüssel, Zero-Knowledge-Beweise, keine vertrauenswürdige Hardware.",
    h1="Ein Routstr-Node kann Ihren Prompt bearbeiten, ohne ihn zu sehen.",
    sub="Vertrauliche Inferenz für Routstr, den dezentralen LLM-Marktplatz, auf dem man mit Cashu bezahlt. Der Node leitet Prompt und Antwort verschlüsselt weiter. Den API-Schlüssel, mit dem er beim Anbieter bezahlt, erhalten Sie nie.",
    b_pwa="Demo-App ausprobieren", b_repo="Quellcode auf GitHub",
    exp="Experimentell und bisher nicht extern geprüft. Verwenden Sie kleine Beträge. <a href=\"#limits\">Was ungelöst ist</a>",
    wire_cap="Wer auf einer Verbindung was lesen kann",
    who=("Sie", "Routstr-Node", "KI-Anbieter"),
    key="TLS-Schlüssel bei {0} und {1}", kn=("Ihnen", "dem Node", "dem Anbieter"),
    wire=[("API-Schlüssel des Nodes", ("sehen Sie nie", "schreibt ihn", "liest ihn")),
          ("Ihr Prompt", ("schreiben Sie", "sieht Chiffretext", "liest ihn")),
          ("Die Antwort", ("lesen Sie", "sieht Chiffretext", "schreibt sie")),
          ("Verbrauch für die Abrechnung", ("lesen Sie", "erhält ihn von Ihnen, mit Beweis", "schreibt ihn"))],
    wire_note="Der Node sieht außerdem Anbieter, Modell, Zeitpunkt und Größen.",
    what_h="Was es ist",
    what_p=["Routstr-Nodes verkaufen den Zugang zu KI-Anbietern wie Venice weiter und werden in Cashu bezahlt. Normalerweise sieht der Node jeden Prompt und jede Antwort, und Sie müssen ihm glauben, dass er das gewünschte Modell ausgeführt hat. Routstr Confidential ändert das für Anfragen, bei denen Sie es verlangen.",
            "Es ist ein Software-Upgrade für den Node und für routstrd, den Client-Daemon. Sie brauchen weder besondere Hardware noch ein neues Konto."],
    how_h="So funktioniert es",
    how=[("Sie sprechen über den Node mit dem Anbieter", "Ihr Client ist der TLS-1.3-Client des Anbieters. Der Node reicht verschlüsselte Records weiter und schreibt selbst nur einen: den, der seinen API-Schlüssel trägt."),
         ("Die TLS-Schlüssel werden gemeinsam berechnet", "Client und Node berechnen die TLS-Schlüssel zusammen, in einer Zwei-Parteien-Berechnung. Der Node erhält daraus den Schlüssel für diesen einen Record. Die Schlüssel für Prompt und Antwort erhält von den beiden nur Ihr Client."),
         ("Beweise legen fest, was jede Seite schreiben darf", "Ein Zero-Knowledge-Beweis zeigt Ihnen, dass der Record des Nodes einer veröffentlichten Vorlage entspricht. Ein zweiter zeigt dem Node, dass am Ende Ihrer Anfrage das vereinbarte Modell und Token-Limit stehen. Bis er gelingt, hält der Node die Anfrage zurück."),
         ("Abgerechnet wird nach den Zahlen des Anbieters", "Ihr Client legt den vom Anbieter gemeldeten Verbrauch mit einem Beweis offen, und der Node rechnet ihn zu den Preisen ab, die er vorher signiert hat.")],
    how_note="Beim Öffnen einer Verbindung werden etwa 16 MB heruntergeladen. Wo der Node HTTP/2 anbietet, nutzen die nächsten Anfragen dieselbe Verbindung.",
    sec_h="Was ungelöst ist",
    sec=[("Was andere weiterhin sehen",
          ["Der Node sieht, welchen Anbieter und welches Modell Sie wann nutzen, wie lang eine Anfrage ist und welche Anfragen sich eine Verbindung teilen.",
           "Er sieht auch die Größe jedes gestreamten Stücks, und die kann einen Teil einer Antwort verraten.",
           "Der Anbieter liest Ihren Prompt wie immer. Er erkennt auch, dass Anfragen auf einer Verbindung von einem Client kommen."]),
         ("Was ein unehrlicher Node tun kann",
          ["Er kann den Dienst verweigern oder nach einer fehlgeschlagenen Anfrage Geld behalten. Dagegen steht nur sein Ruf.",
           "Zu Beginn einer Verbindung könnte er zusätzliche Records schreiben, die Sie nicht sehen. Sie tragen keinen Inhalt von Ihnen, könnten aber ändern, wie der Anbieter ihn behandelt. Bei HTTP/1.1 könnten sie sogar eine Anfrage des Nodes an die Stelle Ihrer Anfrage setzen.",
           "Über einmalige Werte könnte er höchstens 3 Bit pro Verbindung erfahren. Das Argument für diese Grenze ist noch kein Beweis."]),
         ("Was noch nicht geprüft ist",
          ["Die Zwei-Parteien-Berechnung, die HTTP/2-Regeln und die Beweise sind neu. Sie haben keinen veröffentlichten Sicherheitsbeweis und wurden nicht extern geprüft.",
           "Es gibt <a href=\"{formal}\">formale Modelle</a> des Protokolls in Lean 4 und TLA+. Sie prüfen seine Regeln und setzen die kryptografischen Teile voraus."])],
    sec_more="Jede Aussage, und ob sie bewiesen, begründet oder angenommen ist: <a href=\"{claims}\">Sicherheitsaussagen</a> (Englisch).",
    faq_h="Drei häufige Einwände",
    faq=[("Kann der Node meine Tool-Aufrufe, den System-Prompt oder Nachrichten ändern?", "Nein. Ihre Anfrage ist mit Schlüsseln verschlüsselt, die der Node nicht hat. Würde er ein einziges Byte ändern, würde der Anbieter sie ablehnen. Ihr Client prüft außerdem jeden Teil der Antwort, sodass eine veränderte Antwort erkannt und verworfen wird."),
         ("Kann der Node das Modell gegen ein billigeres tauschen oder mir ein teureres berechnen?", "In Ihrer Anfrage nicht. Modellname und Token-Limit stehen verschlüsselt an ihrem Ende, und der Node hält sie zurück, bis Ihr Client bewiesen hat, dass diese Teile der Vereinbarung entsprechen. Abgerechnet wird der vom Anbieter gemeldete Verbrauch zu den vom Node signierten Preisen. Zwei Lücken bleiben: Nach einer fehlgeschlagenen Anfrage kann der Node den reservierten Betrag behalten, und ein unehrlicher Node könnte die oben beschriebenen zusätzlichen Records schreiben."),
         ("Kann der Node meine Prompts und Antworten lesen?", "Nein, er verarbeitet nur Chiffretext, und Ihre Schlüssel verlassen Ihren Rechner nie. Metadaten wie Anbieter, Modell, Zeitpunkt und Größen sieht er aber.")],
    try_h="Ausprobieren",
    ways=[("Im Browser", "In der <a href=\"{pwa}\">Demo-App</a> läuft der ganze Client in einer Webseite. Laden Sie sie über Lightning oder mit einem Cashu-Token auf und chatten Sie. Was Sie prüfen können, steht in der <a href=\"{test}\">Testanleitung</a> (Englisch)."),
          ("Mit eigenen Werkzeugen", "routstrd stellt Ihren Apps eine lokale OpenAI-API bereit. Bauen Sie es aus unseren Branches und nutzen Sie den laufenden Node <a href=\"{node}\">routstr.cypherpunk.today</a>: <a href=\"{client}\">Client einrichten</a> (Englisch)."),
          ("Auf dem eigenen Node", "Ein Node braucht den Branch mit dem vertraulichen Modus und daneben einen Sidecar-Prozess: <a href=\"{run}\">Node betreiben</a> (Englisch).")],
    prs_p="Der Code liegt Routstr in drei Pull Requests vor, die noch nicht gemergt sind:",
    vid_h="Das Protokoll als Zaubershow",
    vid_p="Sieben Tricks in einer KI-Anfrage. 35 Minuten, illustriert, auf Englisch.",
    vid_play="Video abspielen", vid_note="Es wird erst beim Abspielen von Vimeo geladen. Auch im <a href=\"{post}\">englischen Blogbeitrag</a>.",
    read_h="Zum Weiterlesen", paper="Das Paper", spec="Die Spezifikation, Protokoll v3", in_en="Englisch", in_sk="",
    nostr_h="Neuigkeiten auf Nostr",
    nostr_p="Das Projekt schreibt auf Nostr, einem offenen Netz, das keiner Firma gehört. Ihr Browser lädt die Beiträge direkt von Relays und Bilder von dort, wo sie liegen. Diese Seite setzt keine Cookies.",
    nostr_prof="Profil auf njump.me", zaps="Zaps",
    sup_h="Projekt unterstützen", sup_p="Routstr Confidential ist kostenlos und quelloffen. Wählen Sie einen Betrag, bezahlt wird auf der nächsten Seite (Englisch).", sup_cur="Währung",
    showcase="Weitere Projekte", author="Von <a href=\"https://juraj.bednar.io/en/\">Juraj Bednar</a>",
)
T["es"] = dict(
    locale="es_ES", lang_label="Idioma", skip="Saltar al contenido",
    title="Routstr Confidential: inferencia de IA que el nodo de Routstr no puede leer",
    desc="Un nodo de Routstr atiende una petición a un LLM sin ver el prompt ni la respuesta, y tú nunca recibes su clave de API del proveedor. Cálculo a dos partes de las claves TLS, pruebas de conocimiento cero, sin hardware de confianza.",
    h1="Un nodo de Routstr puede atender tu prompt sin verlo.",
    sub="Inferencia confidencial para Routstr, el mercado descentralizado de LLM en el que se paga con Cashu. El nodo transmite cifrados tu prompt y la respuesta. Nunca recibes la clave de API con la que paga al proveedor.",
    b_pwa="Probar la app de demostración", b_repo="Código en GitHub",
    exp="Experimental y, por ahora, sin revisión de seguridad externa. Usa cantidades pequeñas. <a href=\"#limits\">Lo que no está resuelto</a>",
    wire_cap="Quién puede leer qué en una conexión",
    who=("Tú", "Nodo de Routstr", "Proveedor de IA"),
    key="La clave TLS la tienen {0} y {1}", kn=("tu cliente", "el nodo", "el proveedor"),
    wire=[("La clave de API del nodo", ("nunca la ves", "la escribe", "la lee")),
          ("Tu prompt", ("lo escribes", "ve texto cifrado", "lo lee")),
          ("La respuesta", ("la lees", "ve texto cifrado", "la escribe")),
          ("El consumo, para la factura", ("lo lees", "se lo das tú, con una prueba", "lo escribe"))],
    wire_note="El nodo también ve el proveedor, el modelo, el momento y los tamaños.",
    what_h="Qué es",
    what_p=["Los nodos de Routstr revenden acceso a proveedores de IA como Venice y cobran en Cashu. Normalmente el nodo ve cada prompt y cada respuesta, y tienes que confiar en que ejecutó el modelo que pediste. Routstr Confidential cambia eso para las peticiones en las que lo pides.",
            "Es una actualización de software del nodo y de routstrd, el demonio cliente. No necesitas hardware especial ni una cuenta nueva."],
    how_h="Cómo funciona",
    how=[("Hablas con el proveedor a través del nodo", "Tu cliente es el cliente TLS 1.3 del proveedor. El nodo retransmite los registros cifrados y él mismo escribe solo uno: el que lleva su clave de API."),
         ("Las claves TLS se calculan entre los dos", "Cliente y nodo calculan juntos las claves TLS, en un cálculo a dos partes. El nodo obtiene la clave de ese único registro. De los dos, solo tu cliente obtiene las claves de tu prompt y de la respuesta."),
         ("Las pruebas fijan lo que cada parte puede escribir", "Una prueba de conocimiento cero te muestra que el registro del nodo coincide con una plantilla publicada. Otra le muestra al nodo que el final de tu petición indica el modelo y el límite de tokens acordados. Hasta que esa prueba pasa, el nodo retiene la petición."),
         ("La factura usa las cifras del proveedor", "Tu cliente revela el consumo que informó el proveedor, con una prueba, y el nodo lo cobra a las tarifas que firmó antes.")],
    how_note="Abrir una conexión descarga unos 16 MB. Si el nodo ofrece HTTP/2, las siguientes peticiones reutilizan la conexión.",
    sec_h="Lo que no está resuelto",
    sec=[("Lo que otros siguen viendo",
          ["El nodo ve qué proveedor y modelo usas y cuándo, cuánto mide una petición y qué peticiones comparten conexión.",
           "También ve el tamaño de cada fragmento transmitido, que puede revelar parte de una respuesta.",
           "El proveedor lee tu prompt, como siempre. También sabe que las peticiones de una misma conexión vienen de un mismo cliente."]),
         ("Lo que puede hacer un nodo deshonesto",
          ["Puede negar el servicio o quedarse con dinero tras una petición fallida. Contra eso solo está su reputación.",
           "Al inicio de una conexión podría escribir registros adicionales que no ves. No llevan tu contenido, pero podrían cambiar cómo lo trata el proveedor. Con HTTP/1.1 podrían incluso poner una petición del nodo en lugar de la tuya.",
           "Podría aprender como máximo 3 bits por conexión sobre valores de un solo uso. El argumento de ese límite aún no es una demostración."]),
         ("Lo que aún no se ha revisado",
          ["El cálculo a dos partes, las reglas de HTTP/2 y las pruebas son nuevos. No tienen una demostración de seguridad publicada ni han tenido revisión externa.",
           "Hay <a href=\"{formal}\">modelos formales</a> del protocolo en Lean 4 y TLA+. Comprueban sus reglas y dan por supuestas las partes criptográficas."])],
    sec_more="Cada afirmación, y si está demostrada, argumentada o supuesta: <a href=\"{claims}\">afirmaciones de seguridad</a> (en inglés).",
    faq_h="Tres objeciones habituales",
    faq=[("¿Puede el nodo cambiar mis llamadas a herramientas, el prompt de sistema o los mensajes?", "No. Tu petición va cifrada con claves que el nodo no tiene; si cambiara un solo byte, el proveedor la rechazaría. Además, tu cliente comprueba cada parte de la respuesta, de modo que una respuesta modificada se detecta y se descarta."),
         ("¿Puede el nodo cambiar el modelo por uno más barato o cobrarme uno más caro?", "En tu petición, no. El nombre del modelo y el límite de tokens van cifrados al final, y el nodo la retiene hasta que tu cliente demuestra que esas partes son lo acordado. Se cobra el consumo que informó el proveedor a las tarifas que firmó el nodo. Quedan dos huecos: tras una petición fallida el nodo puede quedarse con el importe reservado, y un nodo deshonesto podría escribir los registros adicionales descritos arriba."),
         ("¿Puede el nodo leer mis prompts y respuestas?", "No, solo maneja texto cifrado y tus claves nunca salen de tu equipo. Sí ve metadatos como el proveedor, el modelo, el momento y los tamaños.")],
    try_h="Pruébalo",
    ways=[("En el navegador", "La <a href=\"{pwa}\">app de demostración</a> ejecuta todo el cliente en una página web. Recárgala con Lightning o con un token de Cashu y chatea. La <a href=\"{test}\">guía de pruebas</a> (en inglés) dice qué comprobar."),
          ("Con tus propias herramientas", "routstrd ofrece a tus apps una API de OpenAI local. Compílalo desde nuestras ramas y usa el nodo en marcha <a href=\"{node}\">routstr.cypherpunk.today</a>: <a href=\"{client}\">configurar el cliente</a> (en inglés)."),
          ("En tu propio nodo", "Un nodo necesita la rama con el modo confidencial y, a su lado, un proceso sidecar: <a href=\"{run}\">montar un nodo</a> (en inglés).")],
    prs_p="El código está propuesto a Routstr en tres pull requests, aún sin fusionar:",
    vid_h="El protocolo como espectáculo de magia",
    vid_p="Siete trucos en una petición de IA. 35 minutos, con ilustraciones, en inglés.",
    vid_play="Reproducir el vídeo", vid_note="Se carga desde Vimeo al pulsar reproducir. También está en la <a href=\"{post}\">entrada del blog</a> (en inglés).",
    read_h="Para leer más", paper="El artículo técnico", spec="La especificación, protocolo v3", in_en="en inglés", in_sk="",
    nostr_h="Novedades en Nostr",
    nostr_p="El proyecto publica en Nostr, una red abierta que no es de ninguna empresa. Tu navegador carga las publicaciones directamente de los relays y las imágenes de donde estén alojadas. Esta página no usa cookies.",
    nostr_prof="Perfil en njump.me", zaps="Zaps",
    sup_h="Apoya el proyecto", sup_p="Routstr Confidential es gratuito y de código abierto. Elige una cantidad y paga en la página siguiente (en inglés).", sup_cur="Moneda",
    showcase="Más proyectos", author="Por <a href=\"https://juraj.bednar.io/en/\">Juraj Bednar</a>",
)

MONTHS = dict(en="{d} October {y}", sk="{d}. októbra {y}", cs="{d}. října {y}", de="{d}. Oktober {y}", es="{d} de octubre de {y}")  # all posts are from October
CHECKOUT_LANG = dict(en="en", sk="sk", cs="cs", de="en", es="en")  # the checkout page has no German or Spanish
AMOUNTS = (("eur", "EUR", (5, 10, 25)), ("usd", "USD", (5, 10, 25)), ("sats", "sats", (10000, 25000, 50000)))

CSS = """
@font-face{font-family:Archivo;src:url(FONT) format("woff2");font-weight:680;font-display:swap}
@font-face{font-family:"Archivo fallback";src:local("Arial Bold"),local("Arial-BoldMT"),local("Liberation Sans Bold");font-weight:680;size-adjust:106%}
:root{color-scheme:light dark;
--ink:#071b38;--ink2:#0c2547;--inkline:#27466c;--infg:#eef4fa;--inmut:#a9bfd4;--teal:#5fd3c3;--orange:#ff9a5c;
--bg:#fff;--tint:#eef4f6;--fg:#0c1c33;--mut:#47596f;--line:#cfdae2;--acc:#08695f;
--head:Archivo,"Archivo fallback",system-ui,sans-serif;--r:8px}
@media (prefers-color-scheme:dark){:root{--bg:#07111f;--tint:#0c1a2d;--fg:#e6edf5;--mut:#a3b4c7;--line:#24364d;--acc:#6bd9ca}}
*,::before,::after{box-sizing:border-box}
html{-webkit-text-size-adjust:100%;text-size-adjust:100%}
@media (prefers-reduced-motion:no-preference){html{scroll-behavior:smooth}}
body{margin:0;background:var(--bg);color:var(--fg);font:17px/1.6 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
::selection{background:var(--teal);color:var(--ink)}
a{color:var(--acc);text-decoration-thickness:1px;text-underline-offset:.2em}a:hover{text-decoration-thickness:2px}
:focus-visible{outline:3px solid var(--acc);outline-offset:3px;border-radius:3px}
h1,h2,h3{font-family:var(--head);font-weight:680;text-wrap:balance;margin:0}
h1{font-size:clamp(2rem,1.3rem + 2.5vw,3.1rem);line-height:1.1;letter-spacing:-.018em}
h2{font-size:clamp(1.5rem,1.25rem + 1vw,2rem);line-height:1.18;letter-spacing:-.01em}
h3{font-size:1.1rem;line-height:1.3}
p{margin:0 0 1em;text-wrap:pretty}p:last-child{margin-bottom:0}
.skip{position:absolute;left:-999px}.skip:focus{left:8px;top:8px;background:var(--bg);color:var(--fg);padding:10px 14px;z-index:9}
.wrap{max-width:1160px;margin:0 auto;padding:0 20px}
.note{color:var(--mut);font-size:.94rem}
svg.i{width:1em;height:1em;fill:none;stroke:currentColor;stroke-width:2;stroke-linecap:round;stroke-linejoin:round}

.top{background:var(--ink);color:var(--infg)}
.top a{color:var(--infg)}.top :focus-visible{outline-color:var(--teal)}
header .wrap{display:flex;gap:12px;align-items:center;justify-content:space-between;padding-top:14px;padding-bottom:14px}
.brand{display:flex;align-items:center;gap:10px;font:680 1.05rem/1.15 var(--head);text-decoration:none}
.brand img{display:block;width:36px;height:36px;border-radius:8px}
.langs{display:flex;list-style:none;margin:0;padding:0}
.langs a{display:grid;place-items:center;min-width:42px;min-height:42px;border-radius:6px;text-decoration:none;text-transform:uppercase;font-size:14px;color:var(--inmut)}
.langs a:hover{color:var(--infg);background:var(--ink2)}
.langs a[aria-current]{color:var(--infg);font-weight:700;box-shadow:inset 0 -2px var(--teal);border-radius:0}
.hero{display:grid;grid-template-columns:minmax(0,1fr);gap:36px;padding-top:28px;padding-bottom:44px}
.sub{font-size:1.12rem;color:var(--inmut);margin:18px 0 26px;max-width:36em}
.btns{display:flex;gap:12px;flex-wrap:wrap;margin:0 0 22px}
.btn{display:inline-flex;align-items:center;min-height:48px;padding:10px 20px;border-radius:var(--r);border:1px solid #6d8bab;text-decoration:none;font-weight:600;line-height:1.25}
.btn:hover{background:var(--ink2);border-color:var(--infg)}
.top .btn.p{background:var(--teal);color:var(--ink);border-color:var(--teal)}.top .btn.p:hover{background:#84e4d6;border-color:#84e4d6}
.exp{color:var(--inmut);font-size:.94rem;max-width:36em}.exp a{display:inline-block}

.wire{margin:0;border:1px solid var(--inkline);border-radius:12px;padding:18px 0 14px;overflow:hidden}
.wire table{width:100%;table-layout:fixed;border-collapse:separate;border-spacing:0;font-size:.88rem;line-height:1.3;
background:linear-gradient(90deg,transparent 33.33%,var(--ink2) 33.33% 66.67%,transparent 66.67%)}
.wire caption,.wire figcaption{padding:0 18px;text-align:left}
.wire caption{font:680 1.02rem/1.3 var(--head);margin-bottom:14px}
.wire thead th{padding:10px 6px;font:680 .92rem/1.2 var(--head);vertical-align:bottom}
.wire tbody th{padding:12px 18px 5px;text-align:left;font-weight:600;font-size:.95rem;border-top:1px solid var(--inkline)}
.wire small{font-weight:400;font-size:.8rem;color:var(--inmut);display:block}
.wire td{padding:0 0 13px;text-align:center;vertical-align:top;color:var(--infg)}
.wire td span{display:block;padding:0 6px;hyphens:auto}
.wire td.none span,.wire td.seal span{color:var(--inmut)}
.wire tbody{--c:var(--teal)}.wire tbody.k{--c:var(--orange)}
.pipe{display:block;position:relative;height:24px;margin-bottom:3px;color:var(--c)}
.pipe::before{content:"";position:absolute;top:11px;height:2px;background:var(--c)}
.out .pipe::before{left:50%;right:0}.in .pipe::before{left:0;right:50%}.none .pipe::before{left:44%;right:44%;background:var(--inmut)}
.seal .pipe::before,.shown .pipe::before,.seal .pipe::after,.shown .pipe::after{left:0;right:calc(50% + 17px);top:7px;width:auto;height:10px;margin:0;border:0;border-radius:0;background:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='16' height='10'%3E%3Cpath d='M3.7.7h8.6v8.6H3.7z' fill='%235fd3c3' fill-opacity='.18' stroke='%235fd3c3' stroke-width='1.3'/%3E%3C/svg%3E") 0 0/16px 10px round no-repeat}
.seal .pipe::after,.shown .pipe::after{left:calc(50% + 17px);right:0}
.pipe::after{content:"";position:absolute;left:50%;top:5px;width:14px;height:14px;margin-left:-7px;border-radius:50%;border:3px solid var(--c);background:var(--ink)}
.w .pipe::after{background:var(--c)}
.none .pipe::after{content:none}
.pipe svg.i{position:absolute;left:50%;top:-1px;width:34px;height:26px;margin-left:-17px;padding:3px 7px;color:var(--infg)}
.shown .pipe svg.i{color:var(--c);stroke-width:2.6}
.wire figcaption{padding-top:12px;border-top:1px solid var(--inkline);font-size:.88rem;color:var(--inmut)}
@media (prefers-reduced-motion:no-preference){
.seal .pipe::before,.shown .pipe::before,.seal .pipe::after,.shown .pipe::after{animation:flow 3.2s cubic-bezier(.16,1,.3,1) both}
.back .pipe{--from:160px}
@keyframes flow{from{background-position-x:var(--from,-160px)}to{background-position-x:0}}}

main>section{padding:56px 0}
.what{display:grid;gap:44px;grid-template-columns:minmax(0,1fr)}
.what h2,.how h2{margin-bottom:18px}.try h2{margin-bottom:28px}
.vid{position:relative;aspect-ratio:16/9;border-radius:12px;overflow:hidden;background:#0b0b14;margin:0 0 14px}
.vid img,.vid iframe{position:absolute;inset:0;width:100%;height:100%;border:0;object-fit:cover}
.play{position:absolute;inset:0;display:flex;align-items:flex-end;padding:14px;text-decoration:none}
.play span{display:inline-flex;align-items:center;gap:10px;min-height:48px;padding:8px 20px 8px 16px;border-radius:var(--r);background:var(--teal);color:var(--ink);font-weight:600}
.play:hover span{background:#84e4d6}.play:focus-visible{outline-offset:-5px;outline-color:#fff;border-radius:12px}
.play svg{width:16px;height:18px;fill:currentColor}
.vidtext h2{font-size:1.3rem;margin-bottom:6px}

.how ol{list-style:none;margin:0;padding:0;border-bottom:1px solid var(--line)}
.how li{display:grid;gap:6px 40px;padding:20px 0;border-top:1px solid var(--line)}
.how li p{max-width:42em}
.how .note{margin-top:18px}
.band{background:var(--tint);border-block:1px solid var(--line)}
.limits{display:grid;gap:34px;margin-bottom:30px}
.limits ul{margin:12px 0 0;padding:0;list-style:none}
.limits li{padding:12px 0;border-top:1px solid var(--line)}.limits li:last-child{padding-bottom:0}
.side{display:grid;gap:18px 48px;grid-template-columns:minmax(0,1fr)}
.faq details{border-top:1px solid var(--line)}.faq details:last-child{border-bottom:1px solid var(--line)}
summary{display:flex;justify-content:space-between;gap:20px;align-items:baseline;padding:15px 0;cursor:pointer;font-weight:600;list-style:none}
summary::-webkit-details-marker{display:none}summary:hover{color:var(--acc)}
summary svg.i{flex:none;color:var(--acc);transition:transform .2s cubic-bezier(.16,1,.3,1)}[open]>summary svg.i{transform:rotate(45deg)}
.faq details p{padding:0 0 20px;max-width:42em}
.ways{display:grid;gap:28px;margin:0 0 34px}.ways h3{margin-bottom:6px}
.prs a{white-space:nowrap}
.list{list-style:none;margin:0;padding:0}
.list li{display:flex;flex-wrap:wrap;justify-content:space-between;gap:0 24px;padding:12px 0;border-top:1px solid var(--line)}
.list li:last-child{border-bottom:1px solid var(--line)}
.list span{color:var(--mut);font-size:.94rem}
.end{display:grid;gap:52px;grid-template-columns:minmax(0,1fr)}.end h2{margin-bottom:12px}
.nostr-feed{margin:20px 0;--nl-accent:var(--acc);--nl-accent-fg:var(--bg);--nl-heading-font:var(--head);--nl-radius:8px;--nl-muted:var(--mut);--nl-border:var(--line)}
.ids{margin:0;font-size:.94rem;overflow-wrap:anywhere}.ids div{display:flex;flex-wrap:wrap;gap:0 10px;padding:4px 0}.ids dt{color:var(--mut)}.ids dd{margin:0}
.donate{position:relative;border:0;margin:20px 0 0;padding:0}.donate legend{position:absolute;clip-path:inset(50%);width:1px;height:1px;overflow:hidden}
.donate input[type=radio]{position:absolute;opacity:0;pointer-events:none}
.tabs{display:flex;border:1px solid var(--line);border-radius:var(--r);margin-bottom:12px;overflow:hidden}
.tabs label{flex:1;display:grid;place-items:center;min-height:44px;cursor:pointer;color:var(--mut)}.tabs label+label{border-left:1px solid var(--line)}
.tabs label:hover{color:var(--fg)}
.pane{display:none;gap:10px}
.pane button{flex:1;min-height:52px;padding:6px 8px;border-radius:var(--r);border:1px solid var(--acc);background:transparent;color:var(--fg);font:inherit;font-weight:600;font-variant-numeric:tabular-nums;white-space:nowrap;cursor:pointer}
.pane button:hover{background:var(--acc);color:var(--bg)}
#dc-eur:checked~.pane-eur,#dc-usd:checked~.pane-usd,#dc-sats:checked~.pane-sats{display:flex}
#dc-eur:checked~.tabs [for=dc-eur],#dc-usd:checked~.tabs [for=dc-usd],#dc-sats:checked~.tabs [for=dc-sats]{background:var(--fg);color:var(--bg);font-weight:600}
#dc-eur:focus-visible~.tabs [for=dc-eur],#dc-usd:focus-visible~.tabs [for=dc-usd],#dc-sats:focus-visible~.tabs [for=dc-sats]{outline:3px solid var(--acc);outline-offset:-6px;outline-color:var(--teal)}
footer{border-top:1px solid var(--line);padding:26px 0 40px;color:var(--mut);font-size:.94rem}
footer .wrap{display:flex;flex-wrap:wrap;justify-content:space-between;gap:6px 32px}
footer ul{list-style:none;display:flex;gap:0 20px;flex-wrap:wrap;padding:0;margin:0}
footer li,footer li a{display:inline-block;padding:4px 0}footer li>a{padding:4px 0}

@media (max-width:480px){.wire thead th{padding-inline:2px;font-size:.82rem}.brand span{display:block}.langs a{min-width:37px}header .wrap{padding-right:12px}.btn{flex:1 1 100%;justify-content:center}}
@media (max-width:359px){header .wrap{gap:6px}.langs a{min-width:31px;font-size:13px}.brand{gap:8px;font-size:.88rem}.brand img{width:30px;height:30px}}
@media (min-width:680px){.how li{grid-template-columns:minmax(0,5fr) minmax(0,8fr)}.ways{grid-template-columns:repeat(3,minmax(0,1fr));gap:36px}.wire small{display:inline;margin-left:10px}}
@media (min-width:940px){
.hero{grid-template-columns:minmax(0,1fr) minmax(0,1.12fr);gap:56px;align-items:center;padding-top:36px;padding-bottom:64px}
.what{grid-template-columns:minmax(0,1fr) minmax(0,1.12fr);gap:56px}
main>section{padding:76px 0}
.limits{grid-template-columns:repeat(3,minmax(0,1fr));gap:44px}.limits h2{grid-column:1/-1;margin:0}
.side{grid-template-columns:minmax(0,5fr) minmax(0,8fr)}
.end{grid-template-columns:minmax(0,8fr) minmax(0,5fr);gap:72px}
#support{position:sticky;top:40px;align-self:start}}
"""

SPRITE = ('<svg width="0" height="0" style="position:absolute" aria-hidden="true">'
          '<symbol id="lock" viewBox="0 0 24 24"><path d="M5 11h14v9H5zM8 11V8a4 4 0 0 1 8 0v3"/></symbol>'
          '<symbol id="check" viewBox="0 0 24 24"><path d="m4 12.5 5 5L20 6.5"/></symbol>'
          '<symbol id="plus" viewBox="0 0 24 24"><path d="M12 4v16M4 12h16"/></symbol></svg>')
ICON = lambda n: f'<svg class="i" aria-hidden="true"><use href="#{n}"/></svg>'

# one row of the diagram: which key opens it (indexes into kn), then the drawing of the three cells
WIRE = [("k", (1, 2), ("none", "out w", "in")),
        ("", (0, 2), ("out w", "seal", "in")),
        ("", (0, 2), ("out", "seal back", "in w")),
        ("", (0, 2), ("out", "shown back", "in w"))]

PLAY_JS = ('document.querySelector(".play").addEventListener("click",function(v){v.preventDefault();var f=document.createElement("iframe");'
           'f.src="https://player.vimeo.com/video/"+this.dataset.video+"?dnt=1&autoplay=1";f.title=this.dataset.title;'
           'f.allow="autoplay; fullscreen; picture-in-picture";f.allowFullscreen=true;this.parentNode.replaceChildren(f);f.focus()})')


def asset(path):
    return f"{path}?v={sha256((ROOT / path).read_bytes()).hexdigest()[:8]}"


def tie(code, s):
    """Slovak and Czech do not leave a one-letter preposition at the end of a line; units stay with numbers."""
    s = re.sub(r"(\d) (MB|bity|bits|Bit|minút|minut|minutes|minutos|Minuten)\b", "\\1\u00a0\\2", s)
    s = s.replace("Lean 4", "Lean\u00a04")
    return re.sub(r"(?<![^\s(„>])([KkSsVvZzOoUuAaIi]) (?=\S)", "\\1\u00a0", s) if code in ("sk", "cs") else s


def money(code, cur, v):
    if cur == "sats":
        return f"{v:,}".replace(",", "," if code == "en" else "\u00a0")
    sign = {"EUR": "€", "USD": "$"}[cur]
    return f"{sign}{v}" if code == "en" else f"{v}\u00a0{sign}"


def page(code):
    t = T[code]
    base = "" if code == "en" else "../"
    url = SITE if code == "en" else f"{SITE}{code}/"
    video, post = VIDEO["sk" if code in ("sk", "cs") else "en"]
    fmt = lambda s: tie(code, s).format(**LINKS, post=post[3])
    esc = lambda s: tie(code, e(s, quote=False))
    A = lambda path: base + asset(path)
    href = lambda c: (base or "./") if c == "en" else f"{base}{c}/"
    cur = lambda c: ' aria-current="page"' if c == code else ""
    langs = "".join(f'<li><a href="{href(c)}" hreflang="{c}" lang="{c}" aria-label="{n}" title="{n}"{cur(c)}>{c}</a></li>' for c, n in LANGS)
    langs_foot = "".join(f'<li><a href="{href(c)}" hreflang="{c}" lang="{c}"{cur(c)}>{n}</a></li>' for c, n in LANGS)
    alts = "".join(f'<link rel="alternate" hreflang="{c}" href="{SITE if c == "en" else f"{SITE}{c}/"}">\n' for c, _ in LANGS)

    rows = ""
    for (cls, keys, cells), (label, texts) in zip(WIRE, t["wire"]):
        key = t["key"].format(*(t["kn"][k] for k in keys))
        tds = "".join(f'<td class="{c}"><i class="pipe">{ICON("lock") if "seal" in c else ICON("check") if "shown" in c else ""}</i><span>{esc(x)}</span></td>'
                      for c, x in zip(cells, texts))
        rows += f'<tbody{" class=k" if cls else ""}><tr><th colspan="3" scope="rowgroup">{esc(label)} <small>{esc(key)}</small></th></tr><tr>{tds}</tr></tbody>\n'
    who = "".join(f'<th scope="col">{esc(w)}</th>' for w in t["who"])

    how = "".join(f"<li><h3>{esc(h)}</h3><p>{esc(p)}</p></li>\n" for h, p in t["how"])
    what = "".join(f"<p>{esc(p)}</p>" for p in t["what_p"])
    sec = "".join(f'<div><h3>{esc(h)}</h3><ul>{"".join(f"<li>{fmt(p)}</li>" for p in items)}</ul></div>\n' for h, items in t["sec"])
    faq = "".join(f"<details><summary>{esc(q)}{ICON('plus')}</summary><p>{esc(a)}</p></details>\n" for q, a in t["faq"])
    ways = "".join(f"<div><h3>{esc(h)}</h3><p>{fmt(p)}</p></div>\n" for h, p in t["ways"])
    prs = ", ".join(f'<a href="{u}">{n}</a>' for n, u in PRS)

    reading = [POST_INTRO, POST_MAGIC, GUIDE, PAPER[:1] + (t["paper"],) + PAPER[2:], SPEC[:1] + (t["spec"],) + SPEC[2:]]
    if code in ("sk", "cs"):
        reading[1:3] = [POST_MAGIC_SK, GUIDE_SK]
    items = ""
    for lang, name, meta, u in reading:
        if meta[0] == "2":
            y, _, d = meta.split("-")
            meta = MONTHS[code].format(y=y, d=int(d))
        meta = ", ".join(x for x in (meta, t["in_" + lang]) if x)
        own = f' lang="{lang}"' if lang != code and name not in (t["paper"], t["spec"]) else ""
        items += f'<li><a href="{u}" hreflang="{lang}"{own}>{e(name, quote=False)}</a> <span>{esc(meta)}</span></li>\n'

    radios = "".join(f'<input type="radio" name="dc" id="dc-{k}"{" checked" if i == 0 else ""}>' for i, (k, _, _) in enumerate(AMOUNTS))
    tabs = "".join(f'<label for="dc-{k}">{c}</label>' for k, c, _ in AMOUNTS)
    forms = "".join(
        f'<form class="pane pane-{k}" method="get" action="{CHECKOUT}"><input type="hidden" name="lang" value="{CHECKOUT_LANG[code]}">'
        f'<input type="hidden" name="ref" value="web"><input type="hidden" name="currency" value="{c.upper()}">'
        + "".join(f'<button name="amount" value="{v}">{money(code, c, v)}</button>' for v in vals) + "</form>" for k, c, vals in AMOUNTS)

    return f"""<!doctype html>
<html lang="{code}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{e(t["title"])}</title>
<meta name="description" content="{e(t["desc"])}">
<meta name="theme-color" content="#071b38">
<link rel="canonical" href="{url}">
{alts}<link rel="alternate" hreflang="x-default" href="{SITE}">
<meta property="og:type" content="website">
<meta property="og:site_name" content="Routstr Confidential">
<meta property="og:title" content="{e(t["title"])}">
<meta property="og:description" content="{e(t["desc"])}">
<meta property="og:url" content="{url}">
<meta property="og:image" content="{SITE}{asset(f"img/og-{code}.jpg")}">
<meta property="og:image:width" content="1200">
<meta property="og:image:height" content="630">
<meta property="og:image:alt" content="{e(t["h1"])}">
<meta property="og:locale" content="{t["locale"]}">
{"".join(f'<meta property="og:locale:alternate" content="{T[c]["locale"]}">' + chr(10) for c, _ in LANGS if c != code)}<meta name="twitter:card" content="summary_large_image">
<link rel="icon" type="image/png" sizes="96x96" href="{A("img/icon-96.png")}">
<link rel="apple-touch-icon" href="{A("img/apple-touch-icon.png")}">
<link rel="preload" as="font" type="font/woff2" href="{A("fonts/archivo-680.woff2")}" crossorigin>
<link rel="stylesheet" href="{A("style.css")}">
</head>
<body>
<a class="skip" href="#main">{t["skip"]}</a>
{SPRITE}
<header class="top"><div class="wrap">
<a class="brand" href="./"><img src="{A("img/icon-96.png")}" width="36" height="36" alt=""><div><span>Routstr</span> <span>Confidential</span></div></a>
<nav aria-label="{t["lang_label"]}"><ul class="langs">{langs}</ul></nav>
</div></header>
<main id="main">
<div class="top"><div class="wrap hero">
<div>
<h1>{esc(t["h1"])}</h1>
<p class="sub">{esc(t["sub"])}</p>
<div class="btns"><a class="btn p" href="{PWA}">{t["b_pwa"]}</a><a class="btn" href="{REPO}">{t["b_repo"]}</a></div>
<p class="exp">{fmt(t["exp"])}</p>
</div>
<figure class="wire">
<table>
<caption>{esc(t["wire_cap"])}</caption>
<thead><tr>{who}</tr></thead>
{rows}</table>
<figcaption>{esc(t["wire_note"])}</figcaption>
</figure>
</div></div>
<section><div class="wrap what">
<div><h2>{t["what_h"]}</h2>{what}</div>
<div id="video"><div class="vid"><img src="{A("img/video.webp")}" width="960" height="540" alt="" loading="lazy"><a class="play" href="{post[3]}" data-video="{video}" data-title="{e(t["vid_h"])}"><span><svg viewBox="0 0 16 18" aria-hidden="true"><path d="M1 1v16l14-8z"/></svg>{t["vid_play"]}</span></a></div>
<div class="vidtext"><h2>{t["vid_h"]}</h2><p>{esc(t["vid_p"])} <span class="note">{fmt(t["vid_note"])}</span></p></div></div>
</div></section>
<section class="how" style="padding-top:0"><div class="wrap">
<h2>{t["how_h"]}</h2>
<ol>
{how}</ol>
<p class="note">{esc(t["how_note"])}</p>
</div></section>
<section class="band" id="limits"><div class="wrap">
<div class="limits"><h2>{t["sec_h"]}</h2>
{sec}</div>
<p>{fmt(t["sec_more"])}</p>
</div></section>
<section class="faq"><div class="wrap side"><h2>{t["faq_h"]}</h2><div>
{faq}</div></div></section>
<section class="band try" id="try"><div class="wrap">
<h2>{t["try_h"]}</h2>
<div class="ways">
{ways}</div>
<p class="note prs">{esc(t["prs_p"])} {prs}</p>
</div></section>
<section id="posts"><div class="wrap side"><h2>{t["read_h"]}</h2>
<ul class="list">
{items}</ul></div></section>
<section class="band"><div class="wrap end">
<div id="nostr"><h2>{t["nostr_h"]}</h2><p>{esc(t["nostr_p"])}</p>
<div class="nostr-feed" data-nostr-live data-nprofile="{NPROFILE}" data-limit="3" data-lang="{code}" data-layout="list" data-relays="wss://nostr.cypherpunk.today,wss://relay.primal.net"></div>
<dl class="ids"><div><dt>Nostr</dt><dd>{NIP05}</dd><dd><a href="https://njump.me/{NPROFILE}">{t["nostr_prof"]}</a></dd></div><div><dt>{t["zaps"]}</dt><dd>{LN}</dd></div></dl></div>
<div id="support"><h2>{t["sup_h"]}</h2><p>{esc(t["sup_p"])}</p>
<fieldset class="donate"><legend>{t["sup_cur"]}</legend>{radios}<div class="tabs">{tabs}</div>{forms}</fieldset></div>
</div></section>
</main>
<footer><div class="wrap">
<ul><li>{t["author"]}</li><li><a href="{REPO}">GitHub</a></li><li><a href="https://routstr.ai">Routstr</a></li><li><a href="https://juraj.bednar.io/showcase/">{t["showcase"]}</a></li></ul>
<nav aria-label="{t["lang_label"]}"><ul>{langs_foot}</ul></nav>
</div></footer>
<script>{PLAY_JS}</script>
<script src="{A("nostr-live.js")}" defer></script>
</body>
</html>
"""


def main():
    (ROOT / "style.css").write_text(CSS.strip().replace("FONT", asset("fonts/archivo-680.woff2")) + "\n")
    for code, _ in LANGS:
        out = ROOT if code == "en" else ROOT / code
        out.mkdir(exist_ok=True)
        (out / "index.html").write_text(page(code))
    print("built", [c for c, _ in LANGS])


main()
