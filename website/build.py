#!/usr/bin/env python3
"""Generates the static site for https://cypherpunk.today/routstr-confidential/
index.html (en) and sk/ cs/ de/ es/ index.html. Standard library only: python3 website/build.py
Copy is ours and may contain HTML; nothing here comes from the network."""
import sys
from html import escape as e
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parent
SITE = "https://cypherpunk.today/routstr-confidential/"
NPUB = "npub1k0yd4v6d0jejgtjwzrw3neftp5t904325s3y0j47v5zap97nc68qwuf395"
NPROFILE = "nprofile1qqst8jx6kdxhevey9e8pphgeu54s69jh6c42ggj8e2lx2pwsjlfudrspr3mhxue69uhkummnw3ezucmewp5x2unsw4hxktn5dajxz7gpzemhxue69uhhyetvv9ujuurjd9kkzmpwdejhgkwj5jy"
NIP05 = "routstr-confidential@cypherpunk.today"
LN = "routstr-confidential@pay.cypherpunk.today"
REPO = "https://github.com/jooray/routstr-confidential"
PWA = "https://jooray.github.io/routstr-confidential-pwa/"
PWA_TEST = PWA + "testing/"
NODE = "https://routstr.cypherpunk.today"
ROUTSTR = "https://routstr.ai"
PRS = [("Routstr/routstr-core#855", "https://github.com/Routstr/routstr-core/pull/855"),
       ("Routstr/routstr-sdk#112", "https://github.com/Routstr/routstr-sdk/pull/112"),
       ("Routstr/routstrd#155", "https://github.com/Routstr/routstrd/pull/155")]
LANGS = [("en", "English"), ("sk", "Slovenčina"), ("cs", "Čeština"), ("de", "Deutsch"), ("es", "Español")]
# The shared checkout at hackyourself.io has no "routstr-confidential" app yet (HTTP 404 on 2026-12-07).
# Set True once it is registered in support-widget/server/config/apps.json and deployed.
SUPPORT_LIVE = True
CHECKOUT = "https://hackyourself.io/support/s/routstr-confidential"

B = "https://juraj.bednar.io"
POSTS_EN = [
    ("2026-10-10", "Confidential inference on Routstr without trusted hardware", B + "/en/blog-en/2026/10/10/confidential-inference-on-routstr-without-trusted-hardware/"),
    ("2026-10-12", "Seven magic tricks inside one AI request", B + "/en/blog-en/2026/10/12/seven-magic-tricks-inside-one-ai-request/"),
]
POSTS_SK = [
    ("2026-10-12", "Sedem kúzelníckych trikov v jednej AI požiadavke", B + "/blog/2026/10/12/sedem-kuzelnickych-trikov-v-jednej-ai-poziadavke/"),
]

T = {}
T["en"] = dict(
    locale="en_US", lang_label="Language", skip="Skip to content",
    title="Routstr Confidential: AI inference the Routstr node cannot read",
    desc="A Routstr node serves an LLM request without seeing the prompt or the response, and you never receive its provider API key. Two-party TLS key schedule, zero-knowledge proofs, no trusted hardware.",
    h1="Routstr node serves your prompt. It does not read it.",
    sub="Confidential inference for Routstr, the decentralized LLM marketplace paid with Cashu. The node does not see the prompt or the response, and you never receive the node's provider API key.",
    b_repo="Source on GitHub", b_pwa="Try the demo app", b_test="Testing guide",
    what_h="What it is",
    what_p=["Routstr nodes resell access to AI providers such as Venice and get paid in Cashu. Normally the node sees every prompt and answer, and the client trusts the node to run the model it asked for. Routstr Confidential changes that for the requests where you ask for it.",
            "It is a software upgrade of the node and of routstrd (the client daemon). It needs no special hardware, no enclave and no new account. The protocol also has a formalization in Lean 4."],
    how_h="How it works",
    how=[("You talk to the provider, through the node", "Your client is the TLS 1.3 client of the provider. The node relays the encrypted records and writes only one record itself: the one that carries its API key."),
         ("The key schedule is computed jointly", "Client and node compute the TLS key schedule together (two-party computation). The node ends up with the key for that one record. Only your client gets the keys for your prompt and the answer."),
         ("Proofs pin what each side may write", "Zero-knowledge proofs show that the node's record matches a published template, and that the node writes nothing of yours until your records are proven to match what was agreed (model, token limit)."),
         ("Billing uses the provider's own numbers", "Your client discloses the usage the provider reported, with a proof, and the node charges at the rates it signed beforehand. The node's API key stays on the node.")],
    sec_h="What the node still sees, and what is not solved",
    sec=["The node does not see your prompts or answers, and cannot change them without the provider rejecting the request or your client detecting it. It still sees which provider and model you use, when, how long a request is, which requests share a connection, and the size of each streamed chunk, which can leak part of an answer.",
         "The provider still sees your prompt, as it always does. The node can refuse service or keep money after a failed request; its reputation covers that. At the start of a connection the node could write extra records unseen; they carry none of your content but could change how the provider handles it.",
         "The two-party computation, the HTTP/2 rules and the proofs are new, have no published security proof and have not had an external review. A cheating node could learn at most 3 bits per connection about single-use values, by an argument that is not yet a proof. Opening a connection costs about 16 MB of download. See the <a href=\"{claims}\">security claims</a>."],
    faq_h="Three common objections",
    faq=[("Can the node change my tool calls, system prompt or messages?", "No. Your request is encrypted with keys only your client has; if the node changed one byte, the provider would reject it. Your client also checks every part of the answer, so a modified answer is detected and discarded."),
         ("Can the node swap the model for a cheaper one, or bill me for a dearer one?", "No. The model name and token limit sit at the end of your encrypted request, and the node holds your request back until your client has proven that those parts are what was agreed. The bill is the provider's own usage report at the rates the node signed. The exception is a failed request, where the node may keep the reserved amount."),
         ("Can the node read my prompts and responses?", "No, it handles only ciphertext, and the keys never leave your machine. It still sees metadata such as provider, model, timing and sizes, as listed above.")],
    try_h="Try it",
    try_p="A node that runs this is live at <a href=\"{node}\">routstr.cypherpunk.today</a>. The demo app talks to it from the browser; the <a href=\"{test}\">testing guide</a> says what to check. To run your own node or use routstrd, start with the <a href=\"{setup}\">setup notes</a>.",
    prs_h="In Routstr upstream",
    prs_p="The code is proposed to Routstr as three pull requests, not yet merged:",
    vid_h="Video",
    vid_p="A short illustrated video explains the protocol as a magic show.",
    vid_a="Also in the blog post “Seven magic tricks inside one AI request”",
    posts_h="Blog posts", posts_note="",
    nostr_h="News on Nostr",
    nostr_p="The project posts on Nostr, an open network no company owns. Your browser loads the latest posts straight from relays; this page has no server of its own and sets no cookies.",
    nostr_prof="Profile on njump.me", zaps="Zaps",
    sup_h="Support the project", sup_p="Routstr Confidential is free and open source. You choose the amount and pay on the next page.",
    more_h="Related", routstr="Routstr", author="By <a href=\"https://juraj.bednar.io/en/\">Juraj Bednar</a>.",
)
T["sk"] = dict(
    locale="sk_SK", lang_label="Jazyk", skip="Preskočiť na obsah",
    title="Routstr Confidential: AI inferencia, ktorú Routstr node nevie čítať",
    desc="Routstr node obslúži požiadavku na LLM bez toho, aby videl prompt alebo odpoveď, a vy nikdy nedostanete jeho API kľúč poskytovateľa. Dvojstranný výpočet TLS kľúčov, zero-knowledge dôkazy, bez dôveryhodného hardvéru.",
    h1="Routstr node vybaví váš prompt. Nečíta ho.",
    sub="Dôverná inferencia pre Routstr, decentralizovaný trh s LLM platený cez Cashu. Node nevidí prompt ani odpoveď a vy nikdy nedostanete API kľúč poskytovateľa, ktorý node používa.",
    b_repo="Zdrojový kód na GitHube", b_pwa="Vyskúšať demo aplikáciu", b_test="Návod na testovanie",
    what_h="Čo to je",
    what_p=["Routstr nodes preposielajú prístup k AI poskytovateľom, napríklad Venice, a platia sa v Cashu. Node bežne vidí každý prompt aj odpoveď a klient mu musí veriť, že spustil model, o ktorý žiadal. Routstr Confidential to mení pre požiadavky, pri ktorých si to vyžiadate.",
            "Je to softvérový upgrade nodu a routstrd (klientskeho démona). Nepotrebuje špeciálny hardvér, enklávu ani nový účet. Protokol má aj formalizáciu v Lean 4."],
    how_h="Ako to funguje",
    how=[("S poskytovateľom komunikujete cez node", "Váš klient je TLS 1.3 klient poskytovateľa. Node len prenáša zašifrované záznamy a sám zapisuje jediný: ten, ktorý nesie jeho API kľúč."),
         ("Kľúče TLS sa počítajú spoločne", "Klient a node spolu vypočítajú TLS key schedule (dvojstranný výpočet). Node dostane kľúč len pre ten jeden záznam. Kľúče pre váš prompt a odpoveď dostane iba váš klient."),
         ("Dôkazy určujú, čo smie každá strana zapísať", "Zero-knowledge dôkazy ukazujú, že záznam nodu zodpovedá zverejnenej šablóne a že node nezapíše nič z vášho, kým nie je dokázané, že vaše záznamy zodpovedajú dohodnutému (model, limit tokenov)."),
         ("Účtuje sa podľa čísel poskytovateľa", "Klient odhalí využitie, ktoré nahlásil poskytovateľ, spolu s dôkazom, a node účtuje podľa sadzieb, ktoré vopred podpísal. API kľúč nodu zostáva na nodu.")],
    sec_h="Čo node stále vidí a čo nie je vyriešené",
    sec=["Node nevidí vaše prompty ani odpovede a nemôže ich zmeniť tak, aby to poskytovateľ neodmietol alebo váš klient nezistil. Stále však vidí, ktorého poskytovateľa a model používate, kedy, aká je požiadavka dlhá, ktoré požiadavky zdieľajú spojenie a veľkosť každého streamovaného kúska, čo môže prezradiť časť odpovede.",
         "Poskytovateľ váš prompt vidí ako vždy. Node môže odmietnuť službu alebo si ponechať peniaze po zlyhanej požiadavke; kryje to jeho reputácia. Na začiatku spojenia by node mohol nepozorovane zapísať ďalšie záznamy; nenesú váš obsah, ale mohli by zmeniť, ako ho poskytovateľ spracuje.",
         "Dvojstranný výpočet, pravidlá HTTP/2 a dôkazy sú nové, nemajú publikovaný bezpečnostný dôkaz a neprešli externým posúdením. Podvádzajúci node sa môže dozvedieť najviac 3 bity na spojenie o jednorazových hodnotách, podľa argumentu, ktorý zatiaľ nie je dôkazom. Otvorenie spojenia stojí asi 16 MB sťahovania. Pozrite <a href=\"{claims}\">bezpečnostné tvrdenia</a>."],
    faq_h="Tri časté námietky",
    faq=[("Môže node zmeniť moje volania nástrojov, systémový prompt alebo správy?", "Nie. Požiadavka je zašifrovaná kľúčmi, ktoré má len váš klient; ak by node zmenil čo len jeden bajt, poskytovateľ by ju odmietol. Klient navyše kontroluje každú časť odpovede, takže zmenenú odpoveď odhalí a zahodí."),
         ("Môže node vymeniť model za lacnejší alebo mi účtovať drahší?", "Nie. Názov modelu a limit tokenov sú na konci zašifrovanej požiadavky a node ju zadrží, kým klient nedokáže, že tieto časti zodpovedajú dohode. Účet je správa o využití od poskytovateľa pri sadzbách, ktoré node podpísal. Výnimkou je zlyhaná požiadavka, pri ktorej si node môže ponechať rezervovanú sumu."),
         ("Môže node čítať moje prompty a odpovede?", "Nie, spracúva len šifrovaný text a kľúče nikdy neopustia váš počítač. Metadáta ako poskytovateľ, model, časovanie a veľkosti však vidí, ako je uvedené vyššie.")],
    try_h="Vyskúšajte",
    try_p="Node s touto funkciou beží na <a href=\"{node}\">routstr.cypherpunk.today</a>. Demo aplikácia sa na neho pripája z prehliadača; <a href=\"{test}\">návod na testovanie</a> hovorí, čo kontrolovať. Vlastný node alebo routstrd začnite <a href=\"{setup}\">poznámkami k nastaveniu</a> (anglicky).",
    prs_h="V upstream Routstr",
    prs_p="Kód je navrhnutý do Routstr ako tri pull requesty, zatiaľ nezlúčené:",
    vid_h="Video",
    vid_p="Krátke ilustrované video vysvetľuje protokol ako kúzelnícke vystúpenie.",
    vid_a="Aj v blogovom článku „Sedem kúzelníckych trikov v jednej AI požiadavke“",
    posts_h="Blogové články", posts_note="",
    nostr_h="Novinky na Nostre",
    nostr_p="Projekt píše na Nostr, otvorenú sieť, ktorú nevlastní žiadna firma. Prehliadač načíta najnovšie príspevky priamo z relayov; táto stránka nemá vlastný server a nenastavuje cookies.",
    nostr_prof="Profil na njump.me", zaps="Zapy",
    sup_h="Podporiť projekt", sup_p="Routstr Confidential je zadarmo a open source. Sumu si vyberiete a platíte na ďalšej stránke.",
    more_h="Súvisiace", routstr="Routstr", author="Autor: <a href=\"https://juraj.bednar.io/\">Juraj Bednar</a>.",
)
T["cs"] = dict(
    locale="cs_CZ", lang_label="Jazyk", skip="Přeskočit na obsah",
    title="Routstr Confidential: AI inference, kterou Routstr node neumí číst",
    desc="Routstr node obslouží požadavek na LLM, aniž by viděl prompt nebo odpověď, a vy nikdy nedostanete jeho API klíč poskytovatele. Dvoustranný výpočet TLS klíčů, zero-knowledge důkazy, bez důvěryhodného hardwaru.",
    h1="Routstr node vyřídí váš prompt. Nečte ho.",
    sub="Důvěrná inference pro Routstr, decentralizovaný trh s LLM placený přes Cashu. Node nevidí prompt ani odpověď a vy nikdy nedostanete API klíč poskytovatele, který node používá.",
    b_repo="Zdrojový kód na GitHubu", b_pwa="Vyzkoušet demo aplikaci", b_test="Návod k testování",
    what_h="Co to je",
    what_p=["Routstr nodes přeprodávají přístup k AI poskytovatelům, například Venice, a platí se v Cashu. Node běžně vidí každý prompt i odpověď a klient mu musí věřit, že spustil požadovaný model. Routstr Confidential to mění u požadavků, u nichž si to vyžádáte.",
            "Je to softwarový upgrade nodu a routstrd (klientského démona). Nepotřebuje speciální hardware, enklávu ani nový účet. Protokol má také formalizaci v Lean 4."],
    how_h="Jak to funguje",
    how=[("S poskytovatelem komunikujete přes node", "Váš klient je TLS 1.3 klient poskytovatele. Node jen předává šifrované záznamy a sám zapisuje jediný: ten, který nese jeho API klíč."),
         ("Klíče TLS se počítají společně", "Klient a node spolu vypočítají TLS key schedule (dvoustranný výpočet). Node dostane klíč jen pro ten jeden záznam. Klíče pro váš prompt a odpověď dostane pouze váš klient."),
         ("Důkazy určují, co smí každá strana zapsat", "Zero-knowledge důkazy ukazují, že záznam nodu odpovídá zveřejněné šabloně a že node nezapíše nic z vašeho, dokud není dokázáno, že vaše záznamy odpovídají dohodnutému (model, limit tokenů)."),
         ("Účtuje se podle čísel poskytovatele", "Klient odhalí využití, které nahlásil poskytovatel, spolu s důkazem, a node účtuje podle sazeb, které předem podepsal. API klíč nodu zůstává na nodu.")],
    sec_h="Co node stále vidí a co není vyřešeno",
    sec=["Node nevidí vaše prompty ani odpovědi a nemůže je změnit tak, aby to poskytovatel neodmítl nebo váš klient nezjistil. Stále ale vidí, kterého poskytovatele a model používáte, kdy, jak dlouhý je požadavek, které požadavky sdílejí spojení a velikost každého streamovaného kousku, což může prozradit část odpovědi.",
         "Poskytovatel váš prompt vidí jako vždy. Node může odmítnout službu nebo si ponechat peníze po selhaném požadavku; kryje to jeho reputace. Na začátku spojení by node mohl nepozorovaně zapsat další záznamy; nenesou váš obsah, ale mohly by změnit, jak ho poskytovatel zpracuje.",
         "Dvoustranný výpočet, pravidla HTTP/2 a důkazy jsou nové, nemají publikovaný bezpečnostní důkaz a neprošly externím posouzením. Podvádějící node se může dozvědět nejvýše 3 bity na spojení o jednorázových hodnotách, podle argumentu, který zatím není důkazem. Otevření spojení stojí asi 16 MB stahování. Viz <a href=\"{claims}\">bezpečnostní tvrzení</a> (anglicky)."],
    faq_h="Tři časté námitky",
    faq=[("Může node změnit moje volání nástrojů, systémový prompt nebo zprávy?", "Ne. Požadavek je zašifrovaný klíči, které má jen váš klient; kdyby node změnil jediný bajt, poskytovatel by ho odmítl. Klient navíc kontroluje každou část odpovědi, takže změněnou odpověď odhalí a zahodí."),
         ("Může node vyměnit model za levnější nebo mi účtovat dražší?", "Ne. Název modelu a limit tokenů jsou na konci šifrovaného požadavku a node ho zdrží, dokud klient nedokáže, že tyto části odpovídají dohodě. Účet je zpráva o využití od poskytovatele při sazbách, které node podepsal. Výjimkou je selhaný požadavek, u kterého si node může ponechat rezervovanou částku."),
         ("Může node číst moje prompty a odpovědi?", "Ne, zpracovává jen šifrovaný text a klíče nikdy neopustí váš počítač. Metadata jako poskytovatel, model, časování a velikosti ale vidí, jak je uvedeno výše.")],
    try_h="Vyzkoušejte",
    try_p="Node s touto funkcí běží na <a href=\"{node}\">routstr.cypherpunk.today</a>. Demo aplikace se na něj připojuje z prohlížeče; <a href=\"{test}\">návod k testování</a> říká, co ověřit. Vlastní node nebo routstrd začněte <a href=\"{setup}\">poznámkami k nastavení</a> (anglicky).",
    prs_h="V upstream Routstr",
    prs_p="Kód je navržen do Routstr jako tři pull requesty, zatím nesloučené:",
    vid_h="Video",
    vid_p="Krátké ilustrované video vysvětluje protokol jako kouzelnické vystoupení (ve slovenštině).",
    vid_a="Také v blogovém článku „Seven magic tricks inside one AI request“",
    posts_h="Blogové články", posts_note="Slovenské články jsou první, ostatní jsou anglicky.",
    nostr_h="Novinky na Nostru",
    nostr_p="Projekt píše na Nostr, otevřenou síť, kterou nevlastní žádná firma. Prohlížeč načte nejnovější příspěvky přímo z relayů; tato stránka nemá vlastní server a nenastavuje cookies.",
    nostr_prof="Profil na njump.me", zaps="Zapy",
    sup_h="Podpořit projekt", sup_p="Routstr Confidential je zdarma a open source. Částku si vyberete a platíte na další stránce.",
    more_h="Související", routstr="Routstr", author="Autor: <a href=\"https://juraj.bednar.io/en/\">Juraj Bednar</a>.",
)
T["de"] = dict(
    locale="de_DE", lang_label="Sprache", skip="Zum Inhalt springen",
    title="Routstr Confidential: KI-Inferenz, die der Routstr-Node nicht lesen kann",
    desc="Ein Routstr-Node bedient eine LLM-Anfrage, ohne Prompt oder Antwort zu sehen, und Sie erhalten nie seinen API-Schlüssel des Anbieters. Zwei-Parteien-Berechnung des TLS-Key-Schedules, Zero-Knowledge-Beweise, keine vertrauenswürdige Hardware.",
    h1="Der Routstr-Node bedient Ihren Prompt. Er liest ihn nicht.",
    sub="Vertrauliche Inferenz für Routstr, den dezentralen LLM-Marktplatz, bezahlt mit Cashu. Der Node sieht weder Prompt noch Antwort, und Sie erhalten nie den API-Schlüssel des Anbieters, den der Node nutzt.",
    b_repo="Quellcode auf GitHub", b_pwa="Demo-App ausprobieren", b_test="Testanleitung",
    what_h="Was es ist",
    what_p=["Routstr-Nodes verkaufen den Zugang zu KI-Anbietern wie Venice weiter und werden in Cashu bezahlt. Normalerweise sieht der Node jeden Prompt und jede Antwort, und der Client muss ihm glauben, dass er das gewünschte Modell ausgeführt hat. Routstr Confidential ändert das für Anfragen, bei denen Sie es verlangen.",
            "Es ist ein Software-Upgrade des Nodes und von routstrd (dem Client-Daemon). Es braucht keine besondere Hardware, keine Enklave und kein neues Konto. Das Protokoll hat auch eine Formalisierung in Lean 4."],
    how_h="So funktioniert es",
    how=[("Sie sprechen über den Node mit dem Anbieter", "Ihr Client ist der TLS-1.3-Client des Anbieters. Der Node reicht verschlüsselte Records weiter und schreibt selbst nur einen: den, der seinen API-Schlüssel trägt."),
         ("Der Key Schedule wird gemeinsam berechnet", "Client und Node berechnen den TLS-Key-Schedule zusammen (Zwei-Parteien-Berechnung). Der Node erhält nur den Schlüssel für diesen einen Record. Die Schlüssel für Ihren Prompt und die Antwort erhält nur Ihr Client."),
         ("Beweise legen fest, was jede Seite schreiben darf", "Zero-Knowledge-Beweise zeigen, dass der Record des Nodes zu einer veröffentlichten Vorlage passt und dass der Node nichts von Ihrem schreibt, bevor bewiesen ist, dass Ihre Records dem Vereinbarten entsprechen (Modell, Token-Limit)."),
         ("Abgerechnet wird nach den Zahlen des Anbieters", "Ihr Client legt die vom Anbieter gemeldete Nutzung mit einem Beweis offen, und der Node rechnet zu den vorher signierten Preisen ab. Der API-Schlüssel des Nodes bleibt beim Node.")],
    sec_h="Was der Node weiterhin sieht und was ungelöst ist",
    sec=["Der Node sieht Ihre Prompts und Antworten nicht und kann sie nicht ändern, ohne dass der Anbieter die Anfrage ablehnt oder Ihr Client es bemerkt. Er sieht aber weiterhin, welchen Anbieter und welches Modell Sie nutzen, wann, wie lang eine Anfrage ist, welche Anfragen eine Verbindung teilen und die Größe jedes gestreamten Stücks, was einen Teil einer Antwort verraten kann.",
         "Der Anbieter sieht Ihren Prompt wie immer. Der Node kann den Dienst verweigern oder nach einer fehlgeschlagenen Anfrage Geld behalten; dagegen hilft sein Ruf. Zu Beginn einer Verbindung könnte der Node unbemerkt zusätzliche Records schreiben; sie tragen keinen Inhalt von Ihnen, könnten aber ändern, wie der Anbieter ihn behandelt.",
         "Die Zwei-Parteien-Berechnung, die HTTP/2-Regeln und die Beweise sind neu, haben keinen veröffentlichten Sicherheitsbeweis und wurden nicht extern geprüft. Ein betrügerischer Node könnte höchstens 3 Bit pro Verbindung über einmalige Werte erfahren, nach einem Argument, das noch kein Beweis ist. Eine Verbindung zu öffnen kostet etwa 16 MB Download. Siehe die <a href=\"{claims}\">Sicherheitsaussagen</a> (Englisch)."],
    faq_h="Drei häufige Einwände",
    faq=[("Kann der Node meine Tool-Aufrufe, den System-Prompt oder Nachrichten ändern?", "Nein. Ihre Anfrage ist mit Schlüsseln verschlüsselt, die nur Ihr Client hat; änderte der Node ein einziges Byte, würde der Anbieter sie ablehnen. Ihr Client prüft zudem jeden Teil der Antwort, sodass eine veränderte Antwort erkannt und verworfen wird."),
         ("Kann der Node das Modell gegen ein billigeres tauschen oder mir ein teureres berechnen?", "Nein. Modellname und Token-Limit stehen am Ende Ihrer verschlüsselten Anfrage, und der Node hält sie zurück, bis Ihr Client bewiesen hat, dass diese Teile der Vereinbarung entsprechen. Die Rechnung ist der Nutzungsbericht des Anbieters zu den vom Node signierten Preisen. Die Ausnahme ist eine fehlgeschlagene Anfrage, bei der der Node den reservierten Betrag behalten kann."),
         ("Kann der Node meine Prompts und Antworten lesen?", "Nein, er verarbeitet nur Chiffretext, und die Schlüssel verlassen Ihren Rechner nie. Metadaten wie Anbieter, Modell, Zeitpunkt und Größen sieht er aber, wie oben beschrieben.")],
    try_h="Ausprobieren",
    try_p="Ein Node mit dieser Funktion läuft auf <a href=\"{node}\">routstr.cypherpunk.today</a>. Die Demo-App verbindet sich im Browser damit; die <a href=\"{test}\">Testanleitung</a> sagt, was zu prüfen ist. Für einen eigenen Node oder routstrd beginnen Sie mit den <a href=\"{setup}\">Einrichtungshinweisen</a> (Englisch).",
    prs_h="Im Routstr-Upstream",
    prs_p="Der Code ist Routstr als drei Pull Requests vorgeschlagen, noch nicht gemergt:",
    vid_h="Video",
    vid_p="Ein kurzes illustriertes Video erklärt das Protokoll als Zaubershow (auf Englisch).",
    vid_a="Auch im Blogbeitrag „Seven magic tricks inside one AI request“",
    posts_h="Blogbeiträge", posts_note="Die Beiträge sind auf Englisch.",
    nostr_h="Neuigkeiten auf Nostr",
    nostr_p="Das Projekt schreibt auf Nostr, einem offenen Netz, das keiner Firma gehört. Ihr Browser lädt die neuesten Beiträge direkt von Relays; diese Seite hat keinen eigenen Server und setzt keine Cookies.",
    nostr_prof="Profil auf njump.me", zaps="Zaps",
    sup_h="Projekt unterstützen", sup_p="Routstr Confidential ist kostenlos und quelloffen. Den Betrag wählen Sie und bezahlen auf der nächsten Seite.",
    more_h="Verwandt", routstr="Routstr", author="Von <a href=\"https://juraj.bednar.io/en/\">Juraj Bednar</a>.",
)
T["es"] = dict(
    locale="es_ES", lang_label="Idioma", skip="Saltar al contenido",
    title="Routstr Confidential: inferencia de IA que el nodo de Routstr no puede leer",
    desc="Un nodo de Routstr atiende una petición a un LLM sin ver el prompt ni la respuesta, y tú nunca recibes su clave de API del proveedor. Cálculo a dos partes del key schedule de TLS, pruebas de conocimiento cero, sin hardware de confianza.",
    h1="El nodo de Routstr atiende tu prompt. No lo lee.",
    sub="Inferencia confidencial para Routstr, el mercado descentralizado de LLM que se paga con Cashu. El nodo no ve el prompt ni la respuesta, y tú nunca recibes la clave de API del proveedor que usa el nodo.",
    b_repo="Código en GitHub", b_pwa="Probar la app de demostración", b_test="Guía de pruebas",
    what_h="Qué es",
    what_p=["Los nodos de Routstr revenden acceso a proveedores de IA como Venice y cobran en Cashu. Normalmente el nodo ve cada prompt y cada respuesta, y el cliente tiene que confiar en que ejecutó el modelo pedido. Routstr Confidential cambia eso para las peticiones en las que lo pides.",
            "Es una actualización de software del nodo y de routstrd (el demonio cliente). No necesita hardware especial, enclave ni cuenta nueva. El protocolo tiene además una formalización en Lean 4."],
    how_h="Cómo funciona",
    how=[("Hablas con el proveedor a través del nodo", "Tu cliente es el cliente TLS 1.3 del proveedor. El nodo retransmite los registros cifrados y escribe él mismo solo uno: el que lleva su clave de API."),
         ("El key schedule se calcula entre los dos", "Cliente y nodo calculan juntos el key schedule de TLS (cálculo a dos partes). El nodo obtiene solo la clave de ese registro. Las claves de tu prompt y de la respuesta las obtiene únicamente tu cliente."),
         ("Las pruebas fijan lo que cada parte puede escribir", "Las pruebas de conocimiento cero muestran que el registro del nodo coincide con una plantilla publicada y que el nodo no escribe nada tuyo hasta que se demuestra que tus registros coinciden con lo acordado (modelo, límite de tokens)."),
         ("La facturación usa las cifras del proveedor", "Tu cliente revela el uso que informó el proveedor, con una prueba, y el nodo cobra a las tarifas que firmó antes. La clave de API del nodo se queda en el nodo.")],
    sec_h="Lo que el nodo sigue viendo y lo que no está resuelto",
    sec=["El nodo no ve tus prompts ni respuestas y no puede cambiarlos sin que el proveedor rechace la petición o tu cliente lo detecte. Sí sigue viendo qué proveedor y modelo usas, cuándo, cuánto mide una petición, qué peticiones comparten conexión y el tamaño de cada fragmento transmitido, lo que puede revelar parte de una respuesta.",
         "El proveedor sigue viendo tu prompt, como siempre. El nodo puede negar el servicio o quedarse con dinero tras una petición fallida; lo cubre su reputación. Al inicio de una conexión el nodo podría escribir registros adicionales sin que se vean; no llevan tu contenido, pero podrían cambiar cómo lo trata el proveedor.",
         "El cálculo a dos partes, las reglas de HTTP/2 y las pruebas son nuevos, no tienen una prueba de seguridad publicada ni han tenido revisión externa. Un nodo tramposo podría aprender como máximo 3 bits por conexión sobre valores de un solo uso, según un argumento que aún no es una prueba. Abrir una conexión cuesta unos 16 MB de descarga. Consulta las <a href=\"{claims}\">afirmaciones de seguridad</a> (en inglés)."],
    faq_h="Tres objeciones habituales",
    faq=[("¿Puede el nodo cambiar mis llamadas a herramientas, el prompt de sistema o los mensajes?", "No. Tu petición va cifrada con claves que solo tiene tu cliente; si el nodo cambiara un solo byte, el proveedor la rechazaría. Tu cliente además comprueba cada parte de la respuesta, de modo que una respuesta modificada se detecta y se descarta."),
         ("¿Puede el nodo cambiar el modelo por uno más barato o cobrarme uno más caro?", "No. El nombre del modelo y el límite de tokens van al final de tu petición cifrada, y el nodo la retiene hasta que tu cliente demuestra que esas partes son lo acordado. La factura es el informe de uso del propio proveedor a las tarifas que el nodo firmó. La excepción es una petición fallida, en la que el nodo puede quedarse con el importe reservado."),
         ("¿Puede el nodo leer mis prompts y respuestas?", "No, solo maneja texto cifrado y las claves nunca salen de tu equipo. Sí ve metadatos como proveedor, modelo, momento y tamaños, como se indica arriba.")],
    try_h="Pruébalo",
    try_p="Un nodo con esta función funciona en <a href=\"{node}\">routstr.cypherpunk.today</a>. La app de demostración se conecta a él desde el navegador; la <a href=\"{test}\">guía de pruebas</a> dice qué comprobar. Para tu propio nodo o routstrd, empieza por las <a href=\"{setup}\">notas de instalación</a> (en inglés).",
    prs_h="En el upstream de Routstr",
    prs_p="El código está propuesto a Routstr como tres pull requests, aún sin fusionar:",
    vid_h="Vídeo",
    vid_p="Un vídeo ilustrado breve explica el protocolo como un espectáculo de magia (en inglés).",
    vid_a="También en la entrada «Seven magic tricks inside one AI request»",
    posts_h="Entradas del blog", posts_note="Las entradas están en inglés.",
    nostr_h="Novedades en Nostr",
    nostr_p="El proyecto publica en Nostr, una red abierta que no es de ninguna empresa. Tu navegador carga las últimas publicaciones directamente de los relays; esta página no tiene servidor propio y no usa cookies.",
    nostr_prof="Perfil en njump.me", zaps="Zaps",
    sup_h="Apoya el proyecto", sup_p="Routstr Confidential es gratuito y de código abierto. Eliges la cantidad y pagas en la página siguiente.",
    more_h="Relacionado", routstr="Routstr", author="Por <a href=\"https://juraj.bednar.io/en/\">Juraj Bednar</a>.",
)

CHECKOUT_LANG = dict(en="en", sk="sk", cs="cs", de="en", es="en")
SUPPORT_PANES = (("eur", "EUR", ((5, "5 €"), (10, "10 €"), (25, "25 €"))),
                 ("usd", "USD", ((5, "5 $"), (10, "10 $"), (25, "25 $"))),
                 ("sats", "sats", ((10000, "10 000"), (25000, "25 000"), (50000, "50 000"))))

CSS = """
:root{color-scheme:light dark;--bg:#fff;--fg:#1b1d22;--mut:#566;--card:#f3f5f8;--line:#d9dee6;--acc:#8a3df0;--accfg:#fff}
@media (prefers-color-scheme:dark){:root{--bg:#0f1115;--fg:#e8eaee;--mut:#9aa3b2;--card:#181b22;--line:#2a2f3a;--acc:#b58bff;--accfg:#14101c}}
*{box-sizing:border-box}html{scroll-behavior:smooth}
body{margin:0;background:var(--bg);color:var(--fg);font:17px/1.6 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
a{color:var(--acc)}a:focus-visible,button:focus-visible,label:focus-visible{outline:3px solid var(--acc);outline-offset:2px}
.skip{position:absolute;left:-999px}.skip:focus{left:8px;top:8px;background:var(--bg);padding:6px 10px;z-index:9}
.wrap{max-width:860px;margin:0 auto;padding:0 20px}
header.top{border-bottom:1px solid var(--line)}
header.top .wrap{display:flex;gap:16px;align-items:center;justify-content:space-between;padding:12px 20px;flex-wrap:wrap}
.brand{display:flex;align-items:center;gap:10px;font-weight:700;color:var(--fg);text-decoration:none}
.brand img{width:32px;height:32px;border-radius:7px}
.langs{display:flex;gap:4px;list-style:none;margin:0;padding:0}
.langs a{display:block;padding:3px 9px;border-radius:6px;text-decoration:none;text-transform:uppercase;font-size:14px;color:var(--mut)}
.langs a[aria-current]{background:var(--card);color:var(--fg);font-weight:700}
.hero img{display:block;width:100%;height:auto;aspect-ratio:1440/611}
h1{font-size:clamp(1.8rem,5vw,2.6rem);line-height:1.15;margin:28px 0 12px}
h2{font-size:1.5rem;margin:0 0 12px;line-height:1.25}h3{font-size:1.1rem;margin:0 0 4px}
.sub{font-size:1.15rem;color:var(--mut);margin:0 0 20px}
.btns{display:flex;gap:10px;flex-wrap:wrap;margin:0 0 8px}
.btn{display:inline-block;padding:9px 16px;border-radius:8px;border:1px solid var(--line);text-decoration:none;color:var(--fg);font-weight:600}
.btn.p{background:var(--acc);color:var(--accfg);border-color:var(--acc)}
section{padding:32px 0;border-top:1px solid var(--line)}section.first{border-top:0}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(380px,1fr));gap:14px;list-style:none;margin:0;padding:0}
@media (max-width:480px){.cards{grid-template-columns:1fr}}
.cards li{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px 16px}
.cards p{margin:0;color:var(--mut)}
details{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:12px 16px;margin:0 0 10px}
summary{cursor:pointer;font-weight:700}details p{margin:10px 0 0}
ul.plain{padding-left:20px}ul.plain li{margin:4px 0}
.post-date{color:var(--mut);font-variant-numeric:tabular-nums;margin-right:8px}
.note{color:var(--mut);font-size:.95rem}
.vframe{position:relative;aspect-ratio:16/9;border-radius:10px;overflow:hidden;background:#000}
.vframe iframe{position:absolute;inset:0;width:100%;height:100%;border:0}
.vlink{font-size:.9em;margin-top:8px}
.donate input[type=radio]{position:absolute;opacity:0;pointer-events:none}
.donate-tabs{display:flex;gap:6px;margin-bottom:10px}
.donate-tabs label{padding:5px 14px;border:1px solid var(--line);border-radius:6px;cursor:pointer}
.donate .pane{display:none;gap:8px}
.donate button{padding:9px 18px;border-radius:8px;border:1px solid var(--acc);background:var(--bg);color:var(--fg);font:inherit;font-weight:600;cursor:pointer}
#dc-eur:checked~.pane-eur,#dc-usd:checked~.pane-usd,#dc-sats:checked~.pane-sats{display:flex}
#dc-eur:checked~.donate-tabs label[for=dc-eur],#dc-usd:checked~.donate-tabs label[for=dc-usd],#dc-sats:checked~.donate-tabs label[for=dc-sats]{background:var(--acc);color:var(--accfg);border-color:var(--acc)}
.nostr-feed{margin:14px 0}
footer{border-top:1px solid var(--line);padding:24px 0 40px;color:var(--mut);font-size:.95rem}
footer ul{list-style:none;display:flex;gap:14px;flex-wrap:wrap;padding:0;margin:8px 0}
"""


def page(code):
    t = T[code]
    base = "" if code == "en" else "../"
    url = SITE if code == "en" else f"{SITE}{code}/"
    claims = REPO + "/blob/main/docs/SECURITY-CLAIMS.md"
    setup = REPO + "/blob/main/docs/SETUP.md"
    fmt = lambda s: s.format(claims=claims, node=NODE, test=PWA_TEST, setup=setup)
    langs = "".join(
        f'<li><a href="{"./" if c == "en" and code == "en" else (base if c == "en" else (f"{c}/" if code == "en" else f"../{c}/"))}"'
        f' hreflang="{c}" lang="{c}" title="{n}"{" aria-current=\"page\"" if c == code else ""}>{c}</a></li>' for c, n in LANGS)
    alts = "".join(f'<link rel="alternate" hreflang="{c}" href="{SITE if c == "en" else f"{SITE}{c}/"}">\n' for c, _ in LANGS)
    posts = POSTS_SK + POSTS_EN if code in ("sk", "cs") else POSTS_EN
    plist = "".join(f'<li><span class="post-date">{d}</span><a href="{u}" hreflang="{"sk" if (d, n, u) in POSTS_SK else "en"}">{e(n)}</a></li>' for d, n, u in posts)
    vid_url = POSTS_SK[0][2] if code in ("sk", "cs") else POSTS_EN[1][2]
    vid_id = "1235021230" if code in ("sk", "cs") else "1235021232"
    cards = "".join(f"<li><h3>{e(h)}</h3><p>{e(p)}</p></li>" for h, p in t["how"])
    faq = "".join(f"<details><summary>{e(q)}</summary><p>{e(a)}</p></details>" for q, a in t["faq"])
    sec = "".join(f"<p>{fmt(p)}</p>" for p in t["sec"])
    what = "".join(f"<p>{e(p)}</p>" for p in t["what_p"])
    prs = "".join(f'<li><a href="{u}">{n}</a></li>' for n, u in PRS)
    support = ""
    if SUPPORT_LIVE:
        radios = "".join(f'<input type="radio" name="dc" id="dc-{k}" aria-label="{c}"{" checked" if i == 0 else ""}>' for i, (k, c, _) in enumerate(SUPPORT_PANES))
        tabs = "".join(f'<label for="dc-{k}">{c}</label>' for k, c, _ in SUPPORT_PANES)
        forms = "".join(
            f'<form class="pane pane-{k}" method="get" action="{CHECKOUT}"><input type="hidden" name="lang" value="{CHECKOUT_LANG[code]}">'
            f'<input type="hidden" name="ref" value="web"><input type="hidden" name="currency" value="{c.upper()}">'
            + "".join(f'<button name="amount" value="{v}">{l}</button>' for v, l in btns) + "</form>" for k, c, btns in SUPPORT_PANES)
        support = (f'<section id="support" aria-labelledby="support-h"><h2 id="support-h">{t["sup_h"]}</h2><p>{t["sup_p"]}</p>'
                   f'<div class="donate">{radios}<div class="donate-tabs">{tabs}</div>{forms}</div></section>\n')
    return f"""<!doctype html>
<html lang="{code}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{e(t["title"])}</title>
<meta name="description" content="{e(t["desc"])}">
<link rel="canonical" href="{url}">
{alts}<link rel="alternate" hreflang="x-default" href="{SITE}">
<meta property="og:type" content="website">
<meta property="og:title" content="{e(t["title"])}">
<meta property="og:description" content="{e(t["desc"])}">
<meta property="og:url" content="{url}">
<meta property="og:image" content="{SITE}img/og.jpg">
<meta property="og:image:width" content="1200">
<meta property="og:image:height" content="630">
<meta property="og:locale" content="{t["locale"]}">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:title" content="{e(t["title"])}">
<meta name="twitter:description" content="{e(t["desc"])}">
<meta name="twitter:image" content="{SITE}img/og.jpg">
<link rel="icon" href="{base}img/icon-512.png">
<link rel="apple-touch-icon" href="{base}img/apple-touch-icon.png">
<link rel="stylesheet" href="{base}style.css">
</head>
<body>
<a class="skip" href="#main">{t["skip"]}</a>
<header class="top"><div class="wrap">
<a class="brand" href="{base or "./"}"><img src="{base}img/icon-512.png" width="32" height="32" alt="">Routstr Confidential</a>
<nav aria-label="{t["lang_label"]}"><ul class="langs">{langs}</ul></nav>
</div></header>
<div class="hero"><img src="{base}img/banner.webp" width="1440" height="611" alt="Routstr Confidential"></div>
<main id="main" class="wrap">
<section class="first">
<h1>{e(t["h1"])}</h1>
<p class="sub">{e(t["sub"])}</p>
<div class="btns"><a class="btn p" href="{REPO}">{t["b_repo"]}</a><a class="btn" href="{PWA}">{t["b_pwa"]}</a><a class="btn" href="{PWA_TEST}">{t["b_test"]}</a></div>
</section>
<section id="video"><h2>{t["vid_h"]}</h2><p>{t["vid_p"]}</p>
<div class="vframe"><iframe src="https://player.vimeo.com/video/{vid_id}?dnt=1" title="{e(t["vid_h"])}: Routstr Confidential" allow="fullscreen; picture-in-picture" allowfullscreen loading="lazy"></iframe></div>
<p class="vlink"><a href="{vid_url}">{t["vid_a"]}</a></p></section>
<section><h2>{t["what_h"]}</h2>{what}</section>
<section><h2>{t["how_h"]}</h2><ul class="cards">{cards}</ul></section>
<section><h2>{t["sec_h"]}</h2>{sec}</section>
<section><h2>{t["faq_h"]}</h2>{faq}</section>
<section><h2>{t["try_h"]}</h2><p>{fmt(t["try_p"])}</p>
<h3>{t["prs_h"]}</h3><p>{t["prs_p"]}</p><ul class="plain">{prs}</ul></section>
<section id="posts"><h2>{t["posts_h"]}</h2>{f'<p class="note">{t["posts_note"]}</p>' if t["posts_note"] else ""}<ul class="plain">{plist}</ul></section>
<section id="nostr" aria-labelledby="nostr-h"><h2 id="nostr-h">{t["nostr_h"]}</h2><p>{t["nostr_p"]}</p>
<div class="nostr-feed" data-nostr-live data-nprofile="{NPROFILE}" data-limit="4" data-lang="{code}" data-layout="list" data-relays="wss://nostr.cypherpunk.today,wss://relay.primal.net"></div>
<ul class="plain"><li><a href="https://njump.me/{NPROFILE}">{t["nostr_prof"]}</a></li><li>{NIP05}</li><li>{t["zaps"]}: {LN}</li></ul></section>
{support}</main>
<footer><div class="wrap">
<p>{t["author"]} <a href="{REPO}">GitHub</a> · <a href="{ROUTSTR}">{t["routstr"]}</a> · <a href="https://juraj.bednar.io/showcase/">{t["more_h"]}</a>{' · <a href="' + CHECKOUT + '?ref=web&amp;lang=' + CHECKOUT_LANG[code] + '">' + t["sup_h"] + '</a>' if SUPPORT_LIVE else ''}</p>
<ul aria-label="{t["lang_label"]}">{"".join(f'<li><a href="{"./" if c == "en" and code == "en" else (base if c == "en" else (f"{c}/" if code == "en" else f"../{c}/"))}" hreflang="{c}" lang="{c}"{" aria-current=\"page\"" if c == code else ""}>{n}</a></li>' for c, n in LANGS)}</ul>
</div></footer>
<script src="{base}nostr-live.js?v=1.1.0" defer></script>
</body>
</html>
"""


def main():
    (ROOT / "style.css").write_text(CSS.strip() + "\n")
    for code, _ in LANGS:
        out = ROOT if code == "en" else ROOT / code
        out.mkdir(exist_ok=True)
        (out / "index.html").write_text(page(code))
    print("built", [c for c, _ in LANGS])


main()
