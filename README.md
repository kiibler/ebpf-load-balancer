# ebpf-load-balancer
eBPF kuormanjakausohjelman toteutus viiden Docker-kontin ajamalle Flask-sovellukselle.

## Projektin ympäristö

![Projektin ympäristö](ympäristö/env-diagram.png)

Projekti toteutettiin Arch Linux pohjaisella laitteella. Laitteelle luotiin viisi Docker-konttia, jotka liitettiin host-laitteeseen veth-kytkentöjen kautta. Projektiympäristö luodaan `build.sh`-skriptillä, joka luo Docker imagen `Dockerfile`-tiedoston pohjalta, luo sekä käynnistää viisi konttia, ja konfiguroi veth-linkkiparit host-laitteen ja konttien välille. `teardown.sh`-skripti pysäyttää ja poistaa kontit, sekä poistaa Docker imagen.
