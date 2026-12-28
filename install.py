#!/usr/bin/env python3
"""VEYA 30 for a-Shell. Pairing and account access via original siboot 2.6.0."""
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
IPA_HASH = '9415e7ea57ba239ea15359aa4c9f1d0a98432543b43247015da3f20107becbe6'
SIBOOT = 'https://raw.githubusercontent.com/FrizzleM/siboot/main/ashell/bin/siboot.zip'
SB_HASH = '2ed2d678bb1aae7d77ce67958ab71ae2657d89adfbaee72e0defa3479f37c8d2'
DOC = Path.home() / 'Documents'
ROOT = DOC / 'VEYA-Install'
SOURCE = ROOT / 'VEYA-30.ipa'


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
            else:
                step('Этот профиль не разрешает вход через Apple внутри VEYA. Можно продолжить без входа.')
        result[orig] = (raw,rights)
        step(ids[orig]+' до '+exp.astimezone().strftime('%d.%m.%Y %H:%M'))
    return result


def sign(source, out, ids, group, identity, pairs):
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
    installed = {item['CFBundleIdentifier']:item.get('Entitlements') or {}
                 for item in services.installed_apps(device)
                 if item.get('CFBundleIdentifier') in (APP,APP+'.'+team.id)}
    ids = target_ids(team.id,known,installed)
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
        sign(SOURCE,out,ids,group,identity,pairs)
        step('Передаю на этот iPhone')
        services.install(app.device_for_tool(),str(out),lambda s,n:step(f'{s} · {n}%'))
    finally:
        out.unlink(missing_ok=True)
    return 'VEYA установлена. Открой приложение, добавь музыку и выбери строки для виджета.'


def run():
    print('VEYA 30 · a-Shell · персональная подпись')
    ROOT.mkdir(exist_ok=True,parents=True)
    fetch(DIST+SOURCE.name,SOURCE,IPA_HASH)
    library()
    from siboot import main
    from siboot.pairing import flow
    from siboot.apple import accounts
    active = main.Running.load()
    require(not active or not active.answers(),'Закрой siboot через Settings → Quit siboot и запусти команду заново.')
    print('Вход и сопряжение выполняются в стороннем siboot. Не пиши пароль или код в терминал.')
    print('Понадобятся Wi-Fi, режим разработчика и Loopback или совместимое сопряжение.')
    print('Будет использован выбранный в siboot Apple ID. Для него нужны сертификат, до двух App ID и группа VEYA.')
    print('Перед обновлением сохрани резервную копию. Существующая VEYA с такой же подписью обновится.')
    choice = input('1 — установить, 2 — сначала открыть настройки siboot, Enter — выход → ').strip()
    if choice not in ('1','2'):
        return 0
    if choice=='2' or flow.load_record() is None or accounts.in_use() is None:
        print('В siboot открой Tools → Pairing и выполни сопряжение. В Settings выбери свой Apple ID, открой Developer portal для проверки входа. Затем Settings → Quit siboot.')
        if input('Открыть siboot и продолжить установку после выхода? 1 — да → ').strip()!='1':
            return 0
        require(main.main([])==0,'После настройки снова выполни команду VEYA.')
        require(flow.load_record() is not None and accounts.in_use() is not None,
                'Не завершены сопряжение или вход в siboot. Повтори команду и выбери 2.')
    status = main.run_here('apps','VEYA',job,'Установка остановлена')
    if status:
        print('При запросе входа открой настройки через вариант 2. При ошибке подключения проверь Loopback. Приложения не удаляй.')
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
