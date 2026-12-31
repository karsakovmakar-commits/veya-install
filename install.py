#!/usr/bin/env python3
"""VEYA 48 for a-Shell. Download by default. Optional --install uses preconfigured siboot 2.6.0 headlessly."""
import datetime as dt
import hashlib
import os
import plistlib
import re
import sys
import tempfile
import urllib.request
import zipfile
from pathlib import Path

APP = 'app.cutoww.player'
WIDGET = APP + '.widgets'
AI = 'application-identifier'
TI = 'com.apple.developer.team-identifier'
AG = 'com.apple.security.application-groups'
APPLE = 'com.apple.developer.applesignin'
DIST = 'https://raw.githubusercontent.com/karsakovmakar-commits/veya-install/main/'
IPA_HASH = '720c36d228cdd01e0eb6a8e5baf5c7758895f7985c2e8d4668a026870bfcd34a'
SIBOOT = 'https://raw.githubusercontent.com/FrizzleM/siboot/main/ashell/bin/siboot.zip'
SB_HASH = '2ed2d678bb1aae7d77ce67958ab71ae2657d89adfbaee72e0defa3479f37c8d2'
DOC = Path.home() / 'Documents'
ROOT = DOC / 'VEYA-Install'
SOURCE = ROOT / 'VEYA-48.ipa'


def require(ok, message):
    if not ok:
        raise ValueError(message)


def step(message):
    print('•',message,flush=True)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def fetch(url, path, digest):
    if path.is_file() and sha(path)==digest:
        step(path.name+' уже загружен, SHA-256 совпадает')
        return
    step('Скачиваю '+path.name)
    with urllib.request.urlopen(url,timeout=45) as response:
        require(response.geturl().startswith('https://'),'Нужен HTTPS')
        data = response.read(16*1024*1024)
    require(hashlib.sha256(data).hexdigest()==digest,
            'Не совпадает SHA-256 файла '+path.name+'. Проверь версию на GitHub.')
    with tempfile.NamedTemporaryFile(dir=path.parent,delete=False) as out:
        out.write(data)
    if path.exists():
        backup = path.with_name(path.name+'.previous-'+os.urandom(4).hex())
        path.rename(backup)
        step('Предыдущий файл сохранён как '+backup.name)
    os.replace(out.name,path)
    step('SHA-256 совпадает')


def library():
    base = DOC / '.siboot' / 'app'
    current = base / 'current'
    if current.is_file():
        name = current.read_text().strip()
        require(re.fullmatch(r'siboot-[a-fA-F0-9]+\.zip',name),'Проверь установленный siboot')
        package = base / name
        require(package.is_file() and sha(package)==SB_HASH,
                'Нужна проверенная версия siboot 2.6.0. Существующая версия сохранена.')
    else:
        package = ROOT / 'siboot-2.6.0.zip'
        if not package.exists() or sha(package)!=SB_HASH:
            step('Для подписи нужен оригинальный siboot 2.6.0 от FrizzleM.')
            if input('Скачать его с GitHub и запустить? 1 — да, Enter — выход → ').strip() != '1':
                raise SystemExit(0)
        fetch(SIBOOT,package,SB_HASH)
    sys.path.insert(0,str(package))
    from siboot import VERSION
    require(VERSION=='2.6.0','Неизвестная версия siboot')
    step('Оригинальный siboot '+VERSION)


def target_ids(team, known, installed):
    personal = APP+'.'+team
    def owned(bid):
        return installed.get(bid,{}).get(AI)==team+'.'+bid
    if owned(APP):
        base = APP
    elif owned(personal):
        base = personal
    elif APP in known and APP not in installed:
        base = APP
    else:
        base = personal
    require(base not in installed or owned(base),
            'Установленная VEYA подписана иначе. Обновление остановлено, файлы не удалены.')
    if APP in installed and base!=APP:
        step('Другая подпись VEYA. Использую отдельную копию без переноса данных.')
    return {APP:base,WIDGET:base+'.widgets'}


def profiles(ctx, cert, ids, known, group):
    from siboot.sign.bundle import profile_plist
    portal,team = ctx.portal,ctx.team.id
    missing = sum(bid not in known for bid in ids.values())
    require(not ctx.team.free or len(known)+missing<=10,'Недостаточно свободных App ID.')
    catalog = {g['identifier']:g['id'] for g in portal.groups(team)}
    pending = {}
    for orig,bid in ids.items():
        step('Проверяю '+bid)
        app = known.get(bid)
        if app is None:
            app = portal.add_app_id(team,bid,'VEYA Widgets' if orig==WIDGET else 'VEYA')
            old = []
        else:
            previous = profile_plist(portal.profile(team,app))['Entitlements']
            require(previous[AI]==team+'.'+bid,'Прежний профиль не соответствует App ID')
            old = previous.get(AG,[])
            require(isinstance(old,list) and all(catalog.get(g) for g in old),
                    'Не могу подтвердить существующие группы. Привязки не меняю.')
        pending[orig] = (app,old)
    if group not in catalog:
        step('Создаю общую группу VEYA')
        catalog[group] = portal.add_group(team,group,'VEYA')
        if not catalog[group]:
            catalog = {g['identifier']:g['id'] for g in portal.groups(team)}
    require(catalog.get(group),'Apple не вернула группу VEYA')
    result = {}
    for orig,(app,old) in pending.items():
        if group not in old:
            portal.set_groups(team,app,[catalog[k] for k in old+[group]])
        raw = portal.profile(team,app)
        info = profile_plist(raw)
        ent = info['Entitlements']
        require(ent[AI]==team+'.'+ids[orig] and ent[TI]==team,'Профиль другого приложения или команды')
        require(cert.der in info['DeveloperCertificates'],'Сертификата нет в профиле')
        require(ctx.udid.lower() in {s.lower() for s in info['ProvisionedDevices']},'Профиль не содержит этот iPhone')
        require(set(old+[group])<=set(ent.get(AG,[])),'Apple не подтвердила состав групп для '+ids[orig])
        exp = info['ExpirationDate']
        if not exp.tzinfo:
            exp = exp.replace(tzinfo=dt.timezone.utc)
        require(exp>dt.datetime.now(dt.timezone.utc),'Профиль уже истёк')
        rights = {AI:ent[AI],TI:team,AG:[group]}
        if 'get-task-allow' in ent:
            rights['get-task-allow'] = ent['get-task-allow']
        if orig==APP:
            if 'Default' in ent.get(APPLE,[]):
                rights[APPLE] = ['Default']
                step('Вход через Apple разрешён профилем')
                # Restore a legacy VEYA iCloud Documents container only with explicit grants.
                container = 'iCloud.'+APP
                grants = {
                    'com.apple.developer.icloud-services':['CloudDocuments'],
                    'com.apple.developer.icloud-container-identifiers':[container],
                    'com.apple.developer.ubiquity-container-identifiers':[container]
                }
                if all(isinstance(ent.get(k),list) and values[0] in ent[k] for k,values in grants.items()):
                    rights.update(grants)
                    step('Профиль разрешает восстановление из контейнера VEYA в iCloud.')

            else:
                step('Профиль не разрешает вход через Apple. Для копии «Любимого» выбери в настройках VEYA личную папку в iCloud Drive.')
        result[orig] = (raw,rights)
        step(ids[orig]+' до '+exp.astimezone().strftime('%d.%m.%Y %H:%M'))
    return result


def sign(source, out, ids, group, identity, pairs, separate=False):
    from siboot.sign import bundle
    require(sha(source)==IPA_HASH,'Изменён IPA')
    ipa = bundle.Ipa(str(source))
    bundles = list(ipa.bundles())
    require(len(bundles)==2 and {b.id for b in bundles}=={APP,WIDGET},'Нужен оригинальный IPA с виджетом')
    plans, edits, expected = {},{},{}
    for b in bundles:
        data,rights = pairs[b.id]
        plans[b.dir] = bundle.Signing(ids[b.id],data,rights)
        edits[b.dir] = {'VeyaGroup':group}
        if b.id == APP and separate:
            edits[b.dir]['CFBundleDisplayName'] = 'VEYA 48'
        expected[ids[b.id]] = (data,rights)
    plan = bundle.Plan(identity,plans,edits)
    packing = bundle.sign(ipa,plan,str(out),lambda n,t:step(f'Подпись {n} из {t}'))
    ipa.write(packing)
    packed = bundle.Ipa(str(out))
    with zipfile.ZipFile(out) as z:
        for b in packed.bundles():
            data,rights = expected.pop(b.id)
            require(b.info['VeyaGroup']==group and z.read(b.dir+'/embedded.mobileprovision')==data,
                    'Ошибка проверки профиля или группы')
            image = b.dir+'/'+b.executable
            res = b.dir+'/_CodeSignature/CodeResources'
            raw = z.read(image)
            packed.files[image].data = raw
            packed.files[res].data = z.read(res)
            offset = raw.rfind(bytes.fromhex('fade7171'))
            require(offset>=0,'Нет прав в подписи')
            size = int.from_bytes(raw[offset+4:offset+8],'big')
            actual = plistlib.loads(raw[offset+8:offset+size])
            require(all(actual.get(k)==v for k,v in rights.items()),'Ошибка прав в подписи')
    require(not expected,'Не хватает компонента')
    bundle.verify(packed)
    step('Проверены права, профили, ресурсы и общая группа обеих целей')


def job(app):
    from siboot import der,install
    from siboot.device import services
    from siboot.sign import codesign
    step('Подключаюсь к iPhone. Держи a-Shell открытым.')
    device = app.device_for_tool()
    require(services.developer_mode(device) is not False,'Включи режим разработчика')
    step('Проверяю выбранную в siboot учётную запись Apple')
    apple = app.apple()
    team = app.team(apple)
    require(re.fullmatch('[A-Z0-9]{10}',team.id),'Неожиданный формат Team ID')
    ctx = app.context(apple,team)
    require(ctx.udid,'Не удалось определить iPhone')
    portal = ctx.portal
    known = {item.identifier:item for item in portal.app_ids(team.id)}
    before = services.installed_apps(device)
    copies = [a for a in before if a.get('CFBundleIdentifier') in (APP,APP+'.'+team.id)
              or re.fullmatch(r'veya(?: [0-9]+)?',str(a.get('CFBundleDisplayName','')).lower())]
    for item in copies:
        step('На iPhone до установки · '+str(item.get('CFBundleDisplayName') or 'VEYA')+
             ' №'+str(item.get('CFBundleVersion','?'))+' · '+str(item.get('CFBundleIdentifier','?')))
    installed = {item['CFBundleIdentifier']:item.get('Entitlements') or {}
                 for item in before
                 if item.get('CFBundleIdentifier') in (APP,APP+'.'+team.id)}
    ids = target_ids(team.id,known,installed)
    separate = any(a.get('CFBundleIdentifier')!=ids[APP] for a in copies)
    if separate:
        step('Ищи новую иконку «VEYA 48». Предыдущая копия останется отдельно.')
    for item in copies:
        version = str(item.get('CFBundleVersion',''))
        if item.get('CFBundleIdentifier')==ids[APP] and version.isdigit():
            require(int(version)<=48,'Уже установлена более новая версия. Откат отменён.')
    group = 'group.veya01.'+team.id
    step('Общая группа '+group)
    step('Проверяю устройство и сертификат. Существующие сертификаты не отзываются.')
    portal.ensure_device(team.id,ctx.udid,ctx.device_name)
    cert = portal.certificate(team.id)
    pairs = profiles(ctx,cert,ids,known,group)
    name = der.name_value(der.cert_info(cert.der).subject,'2.5.4.3') or ''
    identity = codesign.Identity(cert.der,install.chain(cert.der),cert.key,team.id,name)
    with tempfile.NamedTemporaryFile(suffix='.ipa',delete=False) as f:
        out = Path(f.name)
    try:
        sign(SOURCE,out,ids,group,identity,pairs,separate)
        step('Передаю на этот iPhone')
        services.install(app.device_for_tool(),str(out),lambda s,n:step(f'{s} · {n}%'))
    finally:
        out.unlink(missing_ok=True)
    step('iOS завершила установку. Сверяю номер сборки.')
    for item in services.installed_apps(app.device_for_tool()):
        if item.get('CFBundleIdentifier') == ids[APP]:
            require(str(item.get('CFBundleVersion'))=='48',
                    'iOS не подтвердила сборку 48. Установленная версия '+str(item.get('CFBundleVersion','?')))
            return 'Подтверждена сборка №48 · '+ids[APP]+' · Открой «'+str(item.get('CFBundleDisplayName') or ('VEYA 48' if separate else 'VEYA'))+'»'
    raise ValueError('iOS завершила установку, но номер сборки проверить не удалось.')


def run(args=None):
    if args is None:
        args = sys.argv[1:]
    require(args in ([],['--download'],['--install']), 'Доступны --download и --install')
    ROOT.mkdir(exist_ok=True,parents=True)
    fetch(DIST+SOURCE.name,SOURCE,IPA_HASH)
    with zipfile.ZipFile(SOURCE) as ipa:
        for folder,bid in [('Payload/CutPlayer.app/',APP),
                           ('Payload/CutPlayer.app/PlugIns/VeyaWidgets.appex/',WIDGET)]:
            info=plistlib.loads(ipa.read(folder+'Info.plist'))
            require(info.get('CFBundleIdentifier')==bid and str(info.get('CFBundleVersion'))=='48',
                    'Не совпадает сборка приложения или виджета.')
    print('Скачано · VEYA №48 с виджетом')
    print('Файлы → На iPhone → a-Shell → VEYA-Install → VEYA-48.ipa')
    if args!=['--install']:
        print('IPA сохранён. Установка не запускалась.')
        return 0
    print('Режим установки в терминале. Нужны настроенная пара с iPhone, режим разработчика и сохранённый вход.')
    print('Используется выбранный в siboot Apple ID. Для него нужны сертификат, до двух App ID и группа VEYA.')
    print('Сохрани резервную копию перед обновлением. Пароль и коды в терминал не вводи.')
    if input('Подписать и установить VEYA №48? 1 — да, Enter — выход → ').strip()!='1':
        return 0
    library()
    from siboot import main
    from siboot.pairing import flow
    from siboot.apple import accounts
    active=main.Running.load()
    require(not active or not active.answers(),'Другой сеанс siboot активен. Закрой его перед установкой.')
    require(flow.load_record() is not None, 'Не настроено сопряжение с iPhone. IPA сохранён.')
    require(accounts.in_use() is not None, 'Нет сохранённого входа для подписи. IPA сохранён.')
    status=main.run_here('apps','VEYA',job,'Установка остановлена')
    if status:
        print('Файл остался в VEYA-Install. Проверь сопряжение, Loopback и срок действия входа.')
    return status


if __name__=='__main__':
    try:
        sys.exit(run())
    except (KeyboardInterrupt,EOFError):
        print('Отменено')
        sys.exit(1)
    except Exception as error:
        print('Остановлено ·',str(error)[:350])
        sys.exit(1)
