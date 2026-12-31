# Dosya izleme (şüpheli dosya uyarısı)

EduTrace, bilgisayara dışarıdan gelen yeni dosyalara (indirme, USB bellek, Bluetooth, kopyala-yapıştır) bakıp
SHA-256 özetlerini bilinen zararlı yazılım özetleriyle karşılaştırır. **Varsayılan olarak kapalıdır**; panelden
açıkça açmadığınız sürece hiçbir şey izlenmez.

## Neye bakar, neye bakmaz

- Bakılan türler: çalıştırılabilirler (`exe`, `dll`, `msi`, `bat`, `ps1`, `vbs`, `js`, `lnk`, `jar` ...) ve belge/arşivler
  (`docm`, `xlsm`, `pdf`, `zip`, `rar`, `7z`, `iso` ...).
- Her sabit sürücüyü ve takılan her çıkarılabilir sürücüyü izler. Windows'un kendi klasörleri (`Windows`, `Program Files`)
  ve `node_modules`, `.git` gibi derleme klasörleri atlanır.
- Yalnızca özet (hash) kullanılır. Dosya içeriği okunup bir yere gönderilmez, **dosyaları izleyen modülün ağ erişimi yoktur**; yalnızca hazır özet listesi indirilir.
- Bir eşleşme yalnızca uyarıdır. EduTrace dosyayı silmez, taşımaz, engellemez.
- Eşleşme yoksa ya da liste boşsa hiçbir şey olmaz. Liste dışındaki bir dosya için "zararlı" denmez.
- Bu bir antivirüs değildir. Kendi başına yeni ya da özel zararlıyı yakalayamaz; Windows Defender gibi bir antivirüsün
  yerine geçmez, ağ görünürlüğüyle onu tamamlar.

## Zararlı özet listesi

İzleme açıkken motor, bu deponun yayınladığı hazır listeyi günde bir kez indirir ve
`intel\zararli_sha256_indirilen.txt` olarak saklar. Liste haftalık olarak ticari kullanıma açık araştırma
kaynaklarından derlenir: ESET malware-ioc, Cisco Talos IOCs, signature-base ve LOLDrivers (yalnızca kötü amaçlı
sürücüler). Lisanslar ve atıflar listenin yanındaki
[NOTICE.md](https://github.com/TuncayKaynakkan/EduTrace/blob/tehdit-listesi/NOTICE.md) dosyasındadır.

Bu kaynaklar ağırlıkla araştırmacıların incelediği saldırı kampanyalarını kapsar; internette dolaşan her zararlıyı
tanımaz ve antivirüsün yerine geçmez.

Kendi listenizi de ekleyebilirsiniz; motor şu dosyayı ayrıca okur ve ona dokunmaz:

```
<EduTrace motor klasörü>\intel\zararli_sha256.txt
```

Her satırda 64 haneli bir SHA-256 bulunur; `#` ile başlayan satırlar yorumdur, satırın geri kalanı (ad, CSV sütunları)
yok sayılır. Bu dosyadaki değişiklik, izleme açılırken veya liste yenilendiğinde okunur.

## Çalıştığını denemek

EICAR, antivirüsleri denemek için kullanılan zararsız standart test dosyasıdır ve her zaman bilinir. EICAR metnini
bir dosyaya `test.exe` adıyla kaydedin (Defender çoğu zaman dosyayı hemen siler; EduTrace dosya yazılması bittikten
sonra özetine bakar, Defender önce davranırsa uyarı gelmeyebilir). Bu depoya EICAR dizesini koymayın, antivirüsler
depoyu zararlı sanar.
