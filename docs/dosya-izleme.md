# Dosya izleme (şüpheli dosya uyarısı)

EduTrace, bilgisayara dışarıdan gelen yeni dosyalara (indirme, USB bellek, Bluetooth, kopyala-yapıştır) bakıp
SHA-256 özetlerini bilinen zararlı yazılım özetleriyle karşılaştırır. **Varsayılan olarak kapalıdır**; panelden
açıkça açmadığınız sürece hiçbir şey izlenmez.

## Neye bakar, neye bakmaz

- Bakılan türler: çalıştırılabilirler (`exe`, `dll`, `msi`, `bat`, `ps1`, `vbs`, `js`, `lnk`, `jar` ...) ve belge/arşivler
  (`docm`, `xlsm`, `pdf`, `zip`, `rar`, `7z`, `iso` ...).
- Her sabit sürücüyü ve takılan her çıkarılabilir sürücüyü izler. Windows'un kendi klasörleri (`Windows`, `Program Files`)
  ve `node_modules`, `.git` gibi derleme klasörleri atlanır.
- Yalnızca özet (hash) kullanılır. Dosya içeriği okunup bir yere gönderilmez, **bu modülün ağ erişimi yoktur**.
- Bir eşleşme yalnızca uyarıdır. EduTrace dosyayı silmez, taşımaz, engellemez.
- Eşleşme yoksa ya da liste boşsa hiçbir şey olmaz. Liste dışındaki bir dosya için "zararlı" denmez.
- Bu bir antivirüs değildir. Kendi başına yeni ya da özel zararlıyı yakalayamaz; Windows Defender gibi bir antivirüsün
  yerine geçmez, ağ görünürlüğüyle onu tamamlar.

## Zararlı özet listesi

Motor şu dosyayı okur (yoksa yalnızca EICAR test dosyası bilinir):

```
<EduTrace motor klasörü>\intel\zararli_sha256.txt
```

Her satırda 64 haneli bir SHA-256 bulunur; `#` ile başlayan satırlar yorumdur, satırın geri kalanı (ad, CSV sütunları)
yok sayılır. Otomatik indirme yoktur: MalwareBazaar gibi kaynakların dışa aktarımı hesap anahtarı ister, bu yüzden
listeyi kendi kaynağınızdan buraya koyarsınız. Değişiklik, izleme açılırken okunur.

## Çalıştığını denemek

EICAR, antivirüsleri denemek için kullanılan zararsız standart test dosyasıdır ve her zaman bilinir. EICAR metnini
bir dosyaya `test.exe` adıyla kaydedin (Defender çoğu zaman dosyayı hemen siler; EduTrace dosya yazılması bittikten
sonra özetine bakar, Defender önce davranırsa uyarı gelmeyebilir). Bu depoya EICAR dizesini koymayın, antivirüsler
depoyu zararlı sanar.
