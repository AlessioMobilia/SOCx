# Istruzioni per lavorare su SOCx

- Prima di implementare, leggere questo file, analizzare il contesto,
  identificare i file rilevanti e pianificare brevemente l'approccio.
- Scrivere codice semplice e manutenibile, rispettando architettura e convenzioni
  esistenti. Commentare solo quando aiuta la comprensione.
- Aggiornare la documentazione per modifiche a comportamento, API,
  configurazione o flussi d'uso; mantenere aggiornato anche questo file.
- Chiedere prima di modifiche impattanti, soprattutto sull'esperienza utente.
- Non aggiungere informazioni ai risultati IOC copiati senza chiedere prima.
- Verificare con test, TypeScript e build disponibili, dichiarando i limiti.
- Preparare commit piccoli e coerenti; non includere credenziali o file locali.
- Usare pnpm e il lockfile esistente. Consultare `docs/DEVELOPMENT.md`.

## Vincoli confermati nella revisione del 6 settembre 2026

- Quick facts: sei voci iniziali come default, segnali di rischio prioritari,
  altre voci nell'espansione esistente. Valori completi a capo, senza tagli.
  I dettagli IP annidati mantengono il limite esplicito di quattro voci.
- La selezione dei quick facts e il loro layout non devono cambiare il report
  copiato o gli export IOC.
- Smart formatting: gli attributi `data-json` e `data-raw` non sono contenuto
  selezionato; non leggerli neppure nel fallback senza geometria.
- Conservare le assegnazioni dentro valori logfmt tra virgolette e gli spazi
  significativi del JSON preformattato. Aggiungere regressioni positive e negative
  quando si modificano le regole di estrazione.
- I test React usano `vitest.config.mts` per trasformare JSX, preservato invece
  da TypeScript per la build Plasmo.
- Stato della revisione, verifiche e problemi residui:
  `docs/CODE_REVIEW_2026-09-06.md`.

## Regressioni smart formatting dell'8 settembre 2026

- Conservare il formato precedente per una singola riga selezionata fra celle
  di una tabella a due colonne (`host-23: High`), come confermato dall'utente.
- Risolvere una sola volta i composed ranges e usarli per estrazione semantica
  e visiva. Conservare spazi e adiacenza dei nodi nei contenuti preformattati.
- Non scartare righe non riconosciute di testo misto o continuazioni di comandi;
  preferire il testo selezionato quando il parsing non copre tutte le righe.
- Nei campi di testo usare solo la selezione attiva, mai l'intero valore o una
  vecchia selezione della pagina; escludere i campi password.
- Matrice di regressione e limiti: `docs/SMART_FORMATTING_REGRESSIONS.md`.

## Rilasci locali 1.7.2 e 1.7.3

- Pubblicare direttamente da locale su Chrome, Edge e Firefox, come richiesto
  dall'utente; non avviare GitHub Actions e non inviare tag `v*` al remoto.
- Usare le credenziali locali ignorate da Git senza stamparle nei log.
- Preparare il sorgente per i revisori Firefox dal commit esatto di rilascio.
- Per la 1.7.3 avviare la pubblicazione locale senza attendere il completamento,
  come richiesto dall'utente; conservare log ed esiti in `dist/releases/1.7.3`.

## Import/export configurazione dell'11 settembre 2026

- Esportare valori deserializzati con `Storage.getMany`, mai `getAll` (restituisce
  JSON grezzo). Il formato `socx.settings/v2` conserva i tipi originali.
- In import decodificare un solo livello JSON dei backup v1; non modificare
  stringhe annidate o virgolette intenzionali dei backup v2.
- Validare i tipi prima di scrivere o rimuovere impostazioni. Regressioni in
  `src/utility/settingsBackup.test.ts`, incluso il round trip con Plasmo reale.

## Rilascio locale 1.7.4

- Pubblicare la correzione import/export su Chrome, Edge e Firefox da locale.
- Conservare pacchetti, sorgente del commit di rilascio e log in
  `dist/releases/1.7.4`; distinguere invio, approvazione e disponibilità pubblica.

## Revisione del 4 dicembre 2026

- Condividere il check AbuseIPDB delle subnet fra workspace, Bulk Check e
  risultato flottante. Aggregare le segnalazioni per soglia nel background.
- Mostrare l'attribuzione del primo IP utilizzabile come dato campionato.
  Clipboard ed export riportano il riepilogo del blocco. Conservare il
  verdetto anche quando la richiesta di attribuzione fallisce.
- Trattare i dati dei provider come testo nei tooltip e nei CSV. Associare il
  token del catalogo all'origine configurata e rifiutare i redirect autenticati.
- Controlli, rischi residui e proposte in `docs/CODE_REVIEW_2026-12-04.md`.

## Raccolte di query e controlli annullabili

- Supportare raccolte Markdown e file di query testuali accanto ai pack JSON.
  Segnalare le singole voci illeggibili, conservare il pin del catalogo e
  mantenere la validazione stretta dei pack JSON. Formato e compatibilità in
  `docs/QUERY_PACK_FORMAT.md`. La guida pratica per gli autori è
  `docs/READABLE-QUERIES.md` in `socx-query-packs`: aggiornarla quando cambia
  l'importatore Markdown.
- I parametri `<nome>` applicano il quoting del dialetto. `<nome|raw>` è
  esplicito per valori che devono essere inseriti come sintassi della query.
- Disconnettere il controllo subnet quando cambia l'input o si chiude la
  scheda. Interrompere la richiesta al provider quando l'ultimo consumatore
  annulla. Includere la credenziale nell'identità della cache e salvare solo
  il digest, senza includere la chiave in chiaro nei nomi delle voci.

## Ricerca delle query

- Cercare parole e prefissi nei titoli, nelle descrizioni, nei metadati
  pertinenti e nel corpo. Tutti i termini sono in AND e le virgolette
  delimitano frasi esatte. Ordinare i risultati per pertinenza.
- Nelle raccolte Markdown, conservare come descrizione il paragrafo
  introduttivo sotto il titolo della query. Verificare che parole presenti
  solo nella descrizione siano ricercabili anche dopo l'import.

## Metadati delle query Markdown

- Nel Markdown è obbligatorio solo il blocco di codice con il linguaggio.
  Parametri, tag, ATT&CK, riferimenti, id e sezioni restano facoltativi: ciò che
  manca non deve produrre errori né avvisi.
- La lettura è in `readableMarkdown.ts`, la costruzione dei pack in
  `readablePacks.ts`. Mantenere le espressioni regolari lineari: i documenti
  arrivano dalla rete. Casi limite in `readableMetadata.test.ts`.
- Confrontare le definizioni dei parametri campo per campo: il validatore ne
  cambia l'ordine delle chiavi. Un parametro condiviso deve restare unico.
- `<nome>` sostituisce le virgolette scritte attorno; `<nome|raw>` le conserva.
- `queryCatalog.audit.test.ts` carica un catalogo come fa l'estensione, con indici
  inclusi e file Markdown, e confronta i Markdown con i pack JSON generati quando
  esiste la cartella `queries`. Eseguirlo quando cambia l'importatore o il
  generatore.

## Indici con file JSON e Markdown

- In `packs` un file Markdown o di query richiede solo il percorso, anche come
  semplice stringa: contenuto, linguaggio e tipo si leggono dal file. L'indice
  può aggiungere solo `verified` e `labels`. Regressioni in `mixedIndex.test.ts`.
- Il catalogo pubblico continua a elencare solo JSON: le versioni fino alla 1.9.0
  rifiutano un indice con file Markdown descritti in `packs`.

## Aggiunta delle query personali

- Usare il modulo in Options per aggiungere una query o importare un file.
  Il Query workspace apre il modulo e continua a mostrare le query salvate.
- Le aggiunte sono serializzate nel background e preservano le voci esistenti,
  compresi binding IOC e variabili dei pack JSON già in libreria.
- Conservare anche `maxItems`, `labels`, `mitre` e `reference` dei template
  JSON durante importazione e ricostruzione dei pack personali. Verificare
  il round trip in `src/utility/query/userImport.test.ts`.

## Rilascio 1.8.0

- Per questa versione usare GitHub Actions con il tag `v1.8.0` per Chrome,
  Edge e Firefox. Distinguere l'esito dei job dall'approvazione degli store.

## Revisione del 24 dicembre 2026

- Un valore IOC non deve mai poter chiudere la stringa o la regex che lo
  contiene: la strategia `regex` sostituisce virgolette e a capo con `.`,
  `backslash` codifica gli a capo.
- Nella fusione dei tipi racchiudere i confronti tra parentesi. Rifiutarla
  quando la lista è dentro una stringa o una regex (`~= "{{iocs|regex}}"`).
- `src/utility/query/dialects.json` e `dialects/dialects.json` di
  `socx-query-packs` devono contenere gli stessi dialetti.
- Nel catalogo pubblico non usare il filtro `quote`: le versioni precedenti
  alla 1.8 rifiutano l'intero pack.
- Gli aggiornamenti delle sorgenti di query passano dalla coda in `registry.ts`.
  Mantenere i limiti di dimensione per download e cache.
- Nei content script accettare solo clic reali (`event.isTrusted`) ed escludere
  i campi password.
- Verifiche, limiti e proposte aperte in `docs/CODE_REVIEW_2026-12-24.md`.

## Rilascio 1.8.1

- Usare GitHub Actions con il tag `v1.8.1` per Chrome, Edge e Firefox.
- La 1.8.0 è stata inviata solo a Chrome: Edge ha risposto `API Key is Invalid`
  e Mozilla richiedeva di accettare il nuovo accordo per sviluppatori. Prima di
  creare un tag controllare che i secret siano aggiornati.
- Ogni credenziale degli store è un secret GitHub separato. Elenco e comando di
  caricamento in `docs/RELEASE.md`; non reintrodurre un unico secret JSON.

## Rilasci 1.9.0 e 1.9.1

- Usare GitHub Actions con i tag `v1.9.0` e `v1.9.1` per Chrome, Edge e Firefox. La 1.8.1
  poteva essere ancora in revisione: Chrome sostituisce l'invio in sospeso, Edge
  attende la fine della certificazione precedente. Un nuovo tag annulla il
  workflow ancora in corso: attendere che finisca prima di crearlo.

## Rilascio 1.9.2

- Usare GitHub Actions con il tag `v1.9.2` per Chrome, Edge e Firefox, come
  richiesto dall'utente.
