# Civis Link

Civis Link è il programma open source di CivisGIS per assistere e controllare PC Windows via Internet. Il client desktop e il relay sono sviluppati in questo repository.

## Uso

1. Apri lo stesso EXE Windows x64 sui due PC.
2. Sul PC da controllare premi **Ricevi assistenza** e condividi ID e codice temporaneo con la persona autorizzata.
3. Dal PC di controllo inserisci ID e codice e premi **Collegati**. La sessione inizia dopo l’autorizzazione sul PC remoto.

Civis Link supporta desktop, mouse e tastiera, una rubrica locale e l’invio di file in entrambe le direzioni. I PC possono collegarsi al relay pubblico senza Tailscale. L’accesso non presidiato è facoltativo e usa un codice permanente del dispositivo. In questa versione richiede una sessione Windows aperta e sbloccata e l’avvio automatico avviene dopo il login.

Per disattivare l’avvio automatico e invalidare il codice permanente, termina la disponibilità e scegli **Accesso non presidiato → Revoca accesso**. Per rimuovere l’app portatile, chiudila ed elimina l’EXE. Le preferenze locali e l’identità del dispositivo sono conservate separatamente nel profilo Windows.

## Build

- `app/` contiene il client C# WinForms e l’icona. Richiede SDK .NET 10 per la compilazione.
- `relay/` contiene il relay Node.js, il relativo Dockerfile e i test di protocollo.
- [GitHub Actions](../../actions/workflows/windows-native.yml) esegue i test del relay e produce `Civis-Link-x64.exe` con SHA-256.

I file Python presenti alla radice documentano il primo prototipo di associazione. La build del client C# non li importa o compila.

## Code signing policy

Il titolare del repository CivisGIS verifica l’origine della build e approva ogni release firmata. La build produce un singolo EXE Windows x64. La firma pubblica Authenticode è in preparazione. Le build senza firma sono identificate come tali e non costituiscono il download stabile del sito CivisGIS.

Leggi le [note su dati e privacy di Civis Link](PRIVACY.md).

## Licenza

Codice sorgente originale distribuito con [licenza MIT](LICENSE).
