# ebpf-load-balancer
eBPF kuormanjakausohjelman toteutus viiden Docker-kontin ajamalle Flask-sovellukselle.

## Projektin ympäristö

![Projektin ympäristö](ympäristö/env-diagram.png)

Projekti toteutettiin Arch Linux pohjaisella laitteella. Laitteelle luotiin viisi Docker-konttia, jotka liitettiin host-laitteeseen veth-kytkentöjen kautta. Projektiympäristö luodaan `build.sh`-skriptillä, joka luo Docker imagen `Dockerfile`-tiedoston pohjalta, luo sekä käynnistää viisi konttia, ja konfiguroi veth-linkkiparit host-laitteen ja konttien välille. `teardown.sh`-skripti pysäyttää ja poistaa kontit, sekä poistaa Docker imagen.

## Kuormanjakaus

Kuormanjakauksen ingress-polku hyödyntää Express Data Pathia. Egress-polku hyödyntää Traffic Controllia. Host-laite ohjaa paikalliseen TCP-porttiin 5000 tulevan liikenteen yhdelle kuormanjakaus poolin konteista. Kuormanjakauspäätöksen tekemisessä käytetään `jhash`-algoritmia, jolle syötetään arvoiksi lähde IPv4-osoite ja TCP-portti. Saadusta hash-arvosta lasketaan jakojäännös poolissa olevien konttien lukumäärään verrattuna. Lopullista arvoa käytetään indeksinä pooliin, joka on eBPF MAP lista tietorakenne.

Ingress-polulla pakettien kohde IPv4-osoitteeksi asetetaan kuormanjakauspäätöksen jälkeen saadun kontin IPv4-osoite. Muut tarvittavat tiedot, kuten kontin MAC-osoite ja rajapinnan indeksi saadaan suorittamalla `FIB`-pöytä haku. Tämän jälkeen paketti uudelleenohjataan suoraan siihen host-laitteen veth-rajapintaan, joka on kytketty valittuun konttiin. Egress-polulla pakettien lähde IPv4-osoitteeksi muutetaan host-laitteen oma IPv4-osoite.

## Komentorivityökalu

Kuormanjakausohjelmaa käytetään `lb_cli` komentorivityökalun kautta. Työkalu liittää ja poistaa eBPF-ohjelmat host-laitteen rajapinnasta. Lisäksi sen avulla ympäristön kontit lisätään kuormanjako-ohjelman pooliin.

```bash
# `Attach` komento etsii ja lataa host-laitteen oikeaan rajapintaan eBPF-ohjelmat.
$ sudo ./lb_cli attach <HOST IPv4 OSOITE>


# `Detach` komento poistaa eBPF-ohjelmat host-laitteen rajapinnasta sekä tuhoaa kuormanjakausohjelman tarvitsemat resurssit.
$ sudo ./lb_cli detach

# `Add` komento lisää ympäristön kontteja kuormanjakausohjelman pooliin.
$ sudo ./lb_cli add 10.0.0.3 10.0.0.5 10.0.0.7 10.0.0.9 10.0.0.11

# Argumentti `--help` tarjoaa lisää tietoa työkalun käytöstä.
$ sudo ./lb_cli --help attach
Usage: ./lb_cli [--help] attach {IP}
     IP      address of the load balancer frontend interface
```

Komentorivityökalun ja eBPF-ohjelman kokoamiseksi on luotu `Makefile`-tiedosto. Komento `make cli` kokoaa komentorivityökalun ja eBPF-ohjelman.
