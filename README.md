# Civis Link

Sorgenti del prototipo di associazione tra account e PC Windows. L'utente genera un codice temporaneo dal portale. Il client Windows firma la richiesta di associazione con una chiave Ed25519 protetta localmente da DPAPI. Il server può consegnare al client un invito MeshCentral associato al gruppo autorizzato dell'account.

- `pairing.py` gestisce i codici monouso, la firma e le associazioni in SQLite.
- `enrollment_api.py` espone l'associazione come app WSGI per un portale autenticato.
- `windows_enrollment.py` contiene il client Windows per l'associazione.
- `meshcentral_invite.py` verifica l'origine degli inviti.
- `meshcentral_session.cjs` richiede un invito con la sessione dell'utente autorizzato.

L'API richiede una sessione autenticata dal portale. L'adattatore deve impostare `REMOTE_USER` lato server, usare HTTPS e mantenere privati cookie, codici e inviti. Il connettore MeshCentral richiede Node.js e il modulo `ws`. Il codice Python richiede il pacchetto `cryptography`.

Questo archivio contiene la base sorgente. Per compilare la versione pubblica serve ancora una configurazione di produzione con gruppi per account, l'installer e una build automatica. MeshAgent è un progetto esterno e il suo binario non è incluso. [Sorgenti MeshAgent](https://github.com/Ylianst/MeshAgent)
