# IPsum Blacklist Importer voor MikroTik RouterOS

Importeert de [IPsum-feed op niveau 3](https://github.com/stamparm/ipsum/blob/master/levels/3.txt) in de firewall-adreslijst **ipsum**. Het [RouterOS-script](../IPsum-Blacklist-Importer.rsc) downloadt de feed via HTTPS met certificaatcontrole, leest het bestand in blokken van maximaal 32.768 bytes en bouwt eerst de tijdelijke lijst **ipsum-new** op.

De import gaat pas over naar de actieve lijst wanneer de tijdelijke lijst minstens **1.000 vermeldingen** bevat. Bestaande vermeldingen in **ipsum** met een ander commentaar dan **IPsum managed** blijven behouden. Gebruik **ipsum-new** uitsluitend voor dit script. De import ruimt achtergebleven vermeldingen in die tijdelijke lijst op.

## Installatie in WinBox

1. Open **System → Scheduler** en maak een taak **IPsum Banned IPlist** aan.
2. Plak de volledige inhoud van **IPsum-Blacklist-Importer.rsc** in **On Event**. Gebruik **ftp**, **read**, **write** en **test** bij **Policy**, zoals in de geverifieerde opstelling.
3. Kies voor de eerste run een starttijd enkele minuten vooruit volgens de routerklok. Controleer **Next Run** vóór de geplande start.
4. Gebruik voor een dagelijkse run **Interval = 00:00:00** en vink alle weekdagen aan. Kies daarna de gewenste dagelijkse starttijd.
5. Als de lijst voor blokkering moet dienen, laat de toepasselijke firewallregel verwijzen naar de lijst **ipsum**. De import beheert alleen adreslijstvermeldingen.

## Uitvoering controleren

Zoek in WinBox onder **Log** op **[IPsum]**, of gebruik deze opdrachten in de terminal.

```routeros
/log print where topics~"script" and message~"IPsum|executing script"
/ip firewall address-list print count-only where list="ipsum" and comment="IPsum managed"
/ip firewall address-list print count-only where list="ipsum-new"
```

Controleer op **UPDATE STARTED**, **Production blacklist verification successful**, **Final managed entries** en **UPDATE SUCCESSFUL**. Na een geslaagde run hoort de tijdelijke lijst leeg te zijn. De scheduler-teller toont dat de taak is gestart. De eindmeldingen en de telling van de actieve lijst bevestigen het resultaat.

Als de teller stijgt maar een startmelding ontbreekt, controleer ook **System → Scripts → Jobs** op oude jobs. Op de geteste router verhinderde een ophoping van jobs van een andere taak de uitvoering van nieuwe scripts. Na het opruimen startte de IPsum-import via de scheduler.

## Herstel bij een onderbroken import

De overgang naar de actieve lijst is niet atomair. Het script verwijdert eerst de vorige beheerde vermeldingen en verplaatst daarna de nieuwe. Bewaar vóór de eerste run een herstelkopie van de bestaande beheerde vermeldingen. Bij een onderbreking tijdens die overgang pauzeer je de taak, controleer je de aantallen in **ipsum** en **ipsum-new** en herstel je zo nodig de eerdere vermeldingen uit die kopie.

## Gecontroleerde testrun

**VERIFIED** · CCR1036-8G-2S+, RouterOS 7.25.2, geplande uitvoering op 3 december 2026.

| Controle | Uitkomst |
| --- | --- |
| Start en einde volgens de routerklok | 12:35:10–12:37:24 |
| Duur | 2 minuten en 14 seconden |
| Scheduler Run Count | 10 → 11 |
| Beheerde vermeldingen in de actieve lijst | 16.990 |
| Geweigerde vermeldingen | 0 |

De eerdere uitleestest bevestigde dat `/file read ... as-value` een blok van 32.768 bytes teruggeeft aan het script. Uitval tijdens de overgang naar de actieve lijst is niet getest.