# DHCP-to-DNS voor MikroTik RouterOS

Synchroniseert gebonden IPv4-DHCP-leases uit één subnet met statische DNS A-records op dezelfde MikroTik. Het script gebruikt de DHCP-hostnaam in kleine letters en valt terug op een naam op basis van het MAC-adres. Gedeelde namen worden overgeslagen. Bestaande records worden alleen bijgewerkt als het eigendomskenmerk bij dezelfde lease hoort.

Het volledige script staat in [dhcp-to-dns.rsc](dhcp-to-dns.rsc).

## Configuratie

1. Open het script en stel bovenaan de DNS-zone en het DHCP-subnet in. De meegeleverde waarden zijn voorbeelden.
2. Maak in **WinBox → System → Scripts** een script aan met de naam **dhcp-to-dns-sync**. Plak de code in **Source**, selecteer **read**, **write** en **test** bij **Policy** en laat **Don't Require Permissions** uit.
3. Laat **applyChanges** en **removeStale** op **false** staan. Plak de hele code als één blok in WinBox Terminal en controleer de regels **DRY RUN** en **CLEANUP DRY RUN**.
4. Zet **applyChanges** in het opgeslagen script op **true** zodra de voorstellen kloppen. Zet **removeStale** alleen op **true** als verlopen beheerde records automatisch mogen worden verwijderd.
5. Voeg onder **System → Scheduler** een taak toe, of vervang **On Event** van je bestaande DHCP-naar-DNS-taak door **dhcp-to-dns-sync**. Kies een starttijd, stel **Interval** in op **00:05:00** en selecteer ook hier **read**, **write** en **test**.

## Controle

Gebruik WinBox Terminal om de laatste resultaten, de scriptteller en eventuele actieve jobs te zien.

```routeros
/log print where message~"DHCP-to-DNS|dhcp-to-dns-sync"
/system script print where name="dhcp-to-dns-sync"
/system script job print
/ip dns static print count-only where comment~"^managed by dhcp-to-dns for "
```

Controleer vanaf een LAN-client die de MikroTik als DNS-server gebruikt of een toegevoegde naam naar het actuele leaseadres resolveert. De scriptjob hoort na afloop uit **Jobs** te verdwijnen. Bij **not enough permissions** controleer je of zowel script als scheduler dezelfde drie policies hebben.

## Opruimen en terugdraaien

Het script herkent zijn records aan het commentaar **managed by dhcp-to-dns for <MAC>**. Opruiming beperkt zich tot ingeschakelde A-records met dit kenmerk in de ingestelde zone en het ingestelde subnet. Vlak vóór verwijdering controleert het script opnieuw of de combinatie van MAC- en IP-adres nog bij een actieve lease hoort. Bij nul actieve leases in het subnet breekt de opruimstap af.

Schakel de schedulertaak uit om geplande wijzigingen te stoppen. Reeds aangemaakte records blijven staan. Controleer het eigendomskenmerk van afzonderlijke records voordat je ze handmatig verwijdert.

## Teststatus en herkomst

**Getest op een CCR1036-8G-2S+ met RouterOS 7.25.2.** De diagnose las 33 gebonden leases, voegde 23 A-records toe en verifieerde één DNS-resolutie. De geplande proefrun verhoogde de scriptteller en de job verdween na afloop. De beheerder bevestigde daarna dat de geactiveerde taak naar behoren werkt. De GitHub-versie gebruikt voorbeeldnetwerkwaarden en is niet afzonderlijk op de router uitgevoerd.

Deze zelfstandige vervanger ontstond bij het oplossen van een vastgelopen oudere variant van [Eworm dhcp-to-dns](https://github.com/eworm-de/routeros-scripts/blob/main/doc/dhcp-to-dns.md). Het commentaarformaat is behouden om bestaande beheerde records te herkennen.