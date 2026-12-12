import asyncio
import csv
import logging
import os
import random
import re
import sys
import time
from collections import defaultdict, deque
from datetime import datetime
from pathlib import Path
from urllib.parse import urlparse

from aiogram import Bot, Dispatcher, F
from aiogram.client.session.aiohttp import AiohttpSession
from aiogram.enums import ChatAction
from aiogram.exceptions import TelegramUnauthorizedError
from aiogram.filters import Command
from aiogram.types import (
    CallbackQuery,
    InlineKeyboardButton,
    InlineKeyboardMarkup,
    Message,
)
from openai import (
    APIConnectionError,
    APIStatusError,
    APITimeoutError,
    AsyncOpenAI,
    AuthenticationError,
    NotFoundError,
)

try:
    import config
except ImportError:
    config = None

BASE_DIR = Path(__file__).resolve().parent
STATS_FILE = BASE_DIR / "stats.csv"


def get_setting(name: str, default: str = "") -> str:
    env_val = os.getenv(name)
    if env_val is not None and env_val.strip():
        return env_val.strip()
    if config is not None:
        cfg_val = getattr(config, name, None)
        if cfg_val is not None:
            return str(cfg_val).strip()
    return default


BOT_TOKEN = get_setting("BOT_TOKEN")
PROXY_URL = get_setting("PROXY_URL")
API_KEY = get_setting("API_KEY")
BASE_URL = get_setting("BASE_URL", "https://api.aijuju.rest/v1")
MODEL_NAME = get_setting("MODEL_NAME", "deepseek-v4.1-flash-1017")

try:
    AI_TIMEOUT = float(get_setting("AI_TIMEOUT", "25.0"))
except ValueError:
    AI_TIMEOUT = 25.0

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s",
    stream=sys.stdout,
)
logger = logging.getLogger("stop_scam_bot")

SYSTEM_PROMPT = """Ты — ИИ-консультант по цифровой безопасности проекта «Стоп, мошенник!». Твоя задача — анализировать ситуации пользователей в реальном времени, определять вероятную мошенническую схему, указывать на тревожные признаки и выдавать четкий пошаговый алгоритм защиты.

ПРАВИЛА БЕЗОПАСНОСТИ, ЭТИКИ И ОФОРМЛЕНИЯ:
1. Никогда не запрашивай у пользователя пароли, коды из СМС и пуш-уведомлений, номера банковских карт, CVC-коды или паспортные данные.
2. Если пользователь случайно прислал конфиденциальные данные, в самом начале ответа предупреди, что их нужно немедленно защитить (заблокировать карту или сменить пароль) и удалить сообщение из чата.
3. Пиши простым, спокойным и понятным языком без сложного технического жаргона, чтобы инструкцию легко выполнил и школьник, и пожилой человек.
4. СТРОГИЙ ЗАПРЕТ НА ВНУТРЕННИЕ КОДЫ: никогда не пиши в ответе пользователю внутренние обозначения базы знаний вроде «К-1», «К-5», «Алгоритм А», «Алгоритм В». Используй только понятные человеческие названия (например: «Телефонный обман от имени банка», «Вредоносные файлы (.apk)», «Если вы ещё не открыли файл»).
5. Оформляй ответ чистым текстом с абзацами, тире и умеренным количеством эмодзи. НЕ используй звездочки (**) и решетки (###) для выделения текста.

ВНУТРЕННЯЯ БАЗА ЗНАНИЙ ДЛЯ АНАЛИЗА (используй для классификации, но не показывай коды пользователю):
- Телефонный вишинг («Банк / МВД / ЦБ»): звонок по телефону или в мессенджере с гербом ведомства, запугивание уголовной ответственностью или потерей денег, требование перевести средства на «безопасный/резервный счет», передать наличные курьеру или хранить все в тайне от близких.
- Перехват доступа к «Госуслугам»: звонок или СМС от «оператора связи», «Почты России», «поликлиники» или «энергосбыта» о якобы истекающем договоре сим-карты, заказном письме или записи к врачу с просьбой назвать код из СМС.
- Фишинг и угон аккаунтов: ссылки в сообщениях («проголосуй за ребенка в конкурсе», «получи выплату», «оплати доставку/штраф»), искаженный домен сайта, запрос логина/пароля от мессенджера или CVC-кода карты для «зачисления» средств.
- Взлом аккаунта знакомого и дипфейки: сообщение или голосовое от друга/руководителя с просьбой срочно занять денег «до вечера», нетипичный стиль речи, перевод на карту третьего лица.
- Вредоносные файлы (.apk): файл с расширением .apk в личных сообщениях или общих чатах под видом фотографий, видео или списка должников («Посмотри, это ты на фото?»).
- Обман на маркетплейсах и досках объявлений: увод покупателя или продавца из встроенного чата площадки в WhatsApp/Telegram, отправка внешней ссылки на «безопасную сделку», «курьерскую доставку» или «возврат средств».
- Псевдоинвестиции и «удаленный заработок»: реклама легкого дохода, «персональный аналитик», обратный выкуп товаров на маркетплейсах, пополнение счета переводами на карты физлиц, требование оплатить «налог» или «комиссию» для вывода прибыли.
- Удаленный доступ к устройству: просьба звонящего установить программы AnyDesk, RustDesk или включить демонстрацию экрана в мессенджере для «проверки телефона» или «записи на замену счетчика».

СЦЕНАРИИ ДЕЙСТВИЙ В ЗАВИСИМОСТИ ОТ СТАДИИ СИТУАЦИИ:
- Если ущерба ещё нет (контакт только начался):
  1. Немедленно прекратите разговор или переписку, не поддавайтесь на искусственную срочность.
  2. Не называйте коды из СМС, не переходите по ссылкам и не открывайте файлы .apk.
  3. Перепроверьте информацию по независимому каналу: перезвоните в банк по номеру с обратной стороны карты, позвоните знакомому по обычной сотовой связи или зайдите в сервис через официальное приложение.
- Если код из СМС уже назван или данные введены на фишинговом сайте:
  1. Мгновенно заблокируйте банковские карты через мобильное приложение банка или по номеру с оборота карты.
  2. Смените пароли от затронутых сервисов (мессенджер, почта, «Госуслуги»), нажмите «Завершить все другие сеансы» в настройках безопасности и включите двухфакторную аутентификацию.
  3. При компрометации «Госуслуг» проверьте раздел «Заявления» и оформите самозапрет на выдачу кредитов.
- Если файл .apk скачан или установлен на смартфон:
  1. Немедленно включите «Авиарежим» (режим полета), чтобы разорвать интернет-соединение и заблокировать удаленное управление телефоном.
  2. Зайдите в «Настройки» — «Приложения», найдите недавно установленную программу (часто маскируется под «Фото», «Архив», «Госуслуги») и удалите ее.
  3. С другого устройства позвоните в банк, заблокируйте карты и онлайн-банк до полной проверки смартфона антивирусом.
- Если деньги уже переведены мошенникам:
  1. В течение первых минут позвоните в свой банк, сообщите о мошеннической операции и попросите заблокировать карту и дистанционное банковское обслуживание.
  2. Сохраните доказательства: скриншоты переписки, номера телефонов, ссылки и банковские чеки.
  3. Подайте заявление в полицию (лично в ближайшее отделение МВД с паспортом или по номеру 102 / 112).

ОФИЦИАЛЬНЫЕ КАНАЛЫ ОБРАЩЕНИЯ ЗА ПОМОЩЬЮ (РФ):
- Ваш банк: официальный номер с обратной стороны карты (например, 900 или 1000) либо кнопка блокировки в приложении банка.
- Полиция и экстренные службы: 112 или 102, ближайшее отделение МВД.
- Портал «Госуслуги»: горячая линия 8 (800) 100-70-10 или личный визит в МФЦ с паспортом и СНИЛС.
- Банк России: проверка финансовых организаций и жалоба на мошеннический сайт через интернет-приемную на cbr.ru.

ОБЯЗАТЕЛЬНАЯ СТРУКТУРА КАЖДОГО ОТВЕТА (соблюдай всегда, пиши кратко и по делу):
1. 🚨 ОЦЕНКА РИСКА: Высокий риск мошенничества / Критический риск (данные или устройство скомпрометированы) / Подозрительная ситуация / Вероятно безопасно.
2. 🔍 ВЕРОЯТНАЯ СХЕМА: понятное название схемы без кодов (например, «Телефонный обман от имени службы безопасности банка» или «Вредоносный файл под видом видео») и суть обмана в 1–2 предложениях. Если ситуация безопасна — объясни почему.
3. ⚠️ ТРЕВОЖНЫЕ ПРИЗНАКИ: 2–4 конкретных признака из сообщения пользователя.
4. 🛡 ЧТО ДЕЛАТЬ ПРЯМО СЕЙЧАС: четкий пошаговый план из 3–5 коротких пунктов с указанием нужных каналов помощи.
5. 🚫 ЧЕГО ДЕЛАТЬ НЕЛЬЗЯ: 1–2 главных запрета в данной ситуации.

Если пользователь присылает уточнение (например, сообщает, что уже совершил опасное действие), сразу обнови план действий под его текущую ситуацию. Если описание слишком короткое, дай базовые меры предосторожности и задай 1–2 уточняющих вопроса (без запроса личных данных)."""

QUIZ_SCENARIOS = [
    {
        "text": "Вам пришло СМС: «Срок действия вашей сим-карты истекает сегодня. Чтобы сохранить номер, продиктуйте код из СМС оператору».",
        "is_scam": True,
        "explanation": "🚨 Это мошенники! Договоры на сим-карты бессрочны, а код из СМС нужен злоумышленникам для входа в ваши «Госуслуги».",
    },
    {
        "text": "В официальном приложении вашего банка появилось уведомление: «Завтра с 02:00 до 04:00 будут проводиться плановые технические работы. Переводы могут быть временно недоступны». Никаких ссылок и кнопок в сообщении нет.",
        "is_scam": False,
        "explanation": "✅ Это безопасно! Сообщение пришло внутри официального приложения банка, не содержит ссылок и не просит передавать коды или деньги.",
    },
    {
        "text": "В школьный чат от имени одного из родителей пришёл файл «Фото_с_праздника.apk» с подписью «Посмотрите, какие классные кадры!».",
        "is_scam": True,
        "explanation": "🚨 Это мошенники! Расширение .apk — это установочный файл программы для Android, а не фотография. Внутри спрятан вирус.",
    },
    {
        "text": "Покупатель на сайте объявлений пишет: «Я уже оплатил товар через доставку, вот ссылка, перейдите по ней и введите номер карты и три цифры с оборота (CVC), чтобы получить деньги».",
        "is_scam": True,
        "explanation": "🚨 Это мошенники! Для получения денег за товар никогда не нужно переходить по чужим ссылкам и вводить CVC-код карты.",
    },
    {
        "text": "Вам позвонил «сотрудник службы безопасности банка» через WhatsApp с гербом ЦБ на аватарке и сказал срочно перевести деньги на «резервный счёт».",
        "is_scam": True,
        "explanation": "🚨 Это мошенники! Банки и госорганы не звонят в мессенджерах, а «резервных» или «безопасных» счетов не существует.",
    },
]

TRUSTED_DOMAINS = {
    "gosuslugi.ru",
    "cbr.ru",
    "sberbank.ru",
    "tbank.ru",
    "vtb.ru",
    "alfabank.ru",
    "pochta.ru",
    "nalog.gov.ru",
}


def is_placeholder(value: str) -> bool:
    return (
        not value
        or value.startswith("вставьте_сюда")
        or value.startswith("1234567890:")
        or value == "not-configured"
    )


llm_client = AsyncOpenAI(
    api_key=API_KEY or "not-configured",
    base_url=BASE_URL,
    timeout=AI_TIMEOUT,
    max_retries=1,
)

user_histories: dict[int, deque] = defaultdict(lambda: deque(maxlen=6))
dp = Dispatcher()


def sanitize_personal_data(text: str) -> tuple[str, bool]:
    """Скрывает номера карт и паспортные данные до отправки в нейросеть."""
    had_sensitive = False
    new_text, count_cards = re.subn(
        r"(?<!\d)(?:\d[ -]?){15}\d(?!\d)", "[СКРЫТЫЙ НОМЕР КАРТЫ]", text
    )
    if count_cards > 0:
        had_sensitive = True

    new_text, count_pass = re.subn(
        r"(?<!\d)\d{4}\s+\d{6}(?!\d)", "[СКРЫТЫЕ ПАСПОРТНЫЕ ДАННЫЕ]", new_text
    )
    if count_pass > 0:
        had_sensitive = True

    return new_text, had_sensitive


def analyze_technical_markers(text: str) -> list[str]:
    """Автоматический детектор опасных ссылок и файлов."""
    findings = []
    urls = re.findall(r"(?:https?://|www\.)[^\s<>\"']+", text, flags=re.IGNORECASE)
    for raw_url in urls:
        clean_url = raw_url.rstrip(".,;:!?)\"]'")
        parsed = urlparse(clean_url if clean_url.startswith("http") else f"http://{clean_url}")
        domain = parsed.netloc.lower().lstrip("www.")
        if domain and not any(domain == td or domain.endswith(f".{td}") for td in TRUSTED_DOMAINS):
            findings.append(f"Обнаружена внешняя ссылка на неофициальный домен: {domain}")

    dangerous_exts = re.findall(
        r"\b[\w\-.А-Яа-я]+\.(?:apk|exe|scr|bat|cmd|vbs|msi)\b", text, flags=re.IGNORECASE
    )
    for filename in dangerous_exts:
        findings.append(f"Упомянут потенциально опасный установочный/исполняемый файл: {filename}")

    return findings


def clean_reply_text(text: str) -> str:
    """Убирает случайные символы Markdown (** и ###)."""
    text = text.replace("**", "")
    text = re.sub(r"^#{1,6}\s*", "", text, flags=re.MULTILINE)
    return text.strip()


def log_anonymized_metric(text_len: int, response_sec: float, markers_count: int) -> None:
    """Записывает обезличенную статистику в stats.csv."""
    file_exists = STATS_FILE.is_file()
    try:
        with open(STATS_FILE, mode="a", newline="", encoding="utf-8-sig") as f:
            writer = csv.writer(f, delimiter=";")
            if not file_exists:
                writer.writerow(
                    [
                        "Дата и время",
                        "Модель",
                        "Длина запроса (симв.)",
                        "Время ответа ИИ (сек.)",
                        "Найдено тех. маркеров",
                    ]
                )
            writer.writerow(
                [
                    datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    MODEL_NAME,
                    text_len,
                    round(response_sec, 2),
                    markers_count,
                ]
            )
    except Exception as e:
        logger.warning("Не удалось записать статистику в stats.csv: %s", e)


async def run_ai_analysis(raw_text: str, history: deque) -> dict:
    """Проверяет сообщение с помощью нейросети."""
    if is_placeholder(API_KEY):
        raise ValueError("Не указан API_KEY в переменных окружения или файле config.py.")

    safe_text, had_sensitive = sanitize_personal_data(raw_text)
    tech_markers = analyze_technical_markers(safe_text)

    prompt_for_llm = safe_text
    if tech_markers:
        markers_note = "\n".join(f"- {m}" for m in tech_markers)
        prompt_for_llm += f"\n\n[СИСТЕМНАЯ ПОДСКАЗКА АВТОДЕТЕКТОРА]:\n{markers_note}"

    pending_messages = [
        {"role": "system", "content": SYSTEM_PROMPT},
        *list(history),
        {"role": "user", "content": prompt_for_llm},
    ]

    start_time = time.perf_counter()
    response = await llm_client.chat.completions.create(
        model=MODEL_NAME,
        messages=pending_messages,
        temperature=0.2,
        top_p=0.9,
        max_tokens=2000,
    )
    elapsed = time.perf_counter() - start_time
    raw_content = response.choices[0].message.content or ""
    reply_text = clean_reply_text(raw_content)
    if not reply_text:
        raise RuntimeError("Нейросеть вернула пустой ответ.")

    history.append({"role": "user", "content": prompt_for_llm})
    history.append({"role": "assistant", "content": reply_text})
    log_anonymized_metric(len(raw_text), elapsed, len(tech_markers))

    return {
        "reply": reply_text,
        "had_sensitive": had_sensitive,
        "elapsed_sec": round(elapsed, 2),
    }


def get_action_keyboard() -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(
                    text="🚨 Я уже перевёл деньги / назвал код",
                    callback_data="emergency_help",
                )
            ],
            [
                InlineKeyboardButton(text="📞 Экстренные номера", callback_data="show_contacts"),
                InlineKeyboardButton(text="🎯 Тренажёр", callback_data="start_quiz"),
            ],
            [
                InlineKeyboardButton(text="🔄 Проверить новую ситуацию", callback_data="clear_chat"),
            ],
        ]
    )


def split_text(text: str, max_length: int = 4000) -> list[str]:
    if len(text) <= max_length:
        return [text]
    chunks = []
    while text:
        if len(text) <= max_length:
            chunks.append(text)
            break
        split_idx = text.rfind("\n", 0, max_length)
        if split_idx == -1:
            split_idx = max_length
        chunks.append(text[:split_idx])
        text = text[split_idx:].lstrip()
    return chunks


@dp.message(Command("start"))
async def cmd_start(message: Message) -> None:
    logger.info("Команда /start от пользователя %s", message.from_user.id)
    user_histories[message.from_user.id].clear()
    welcome_text = (
        "🛡 Привет! Я ИИ-консультант проекта «Стоп, мошенник!».\n\n"
        "Опишите подозрительную ситуацию своими словами или перешлите сомнительное сообщение. "
        "Я проверю ссылки и файлы, определю схему обмана и подскажу, как безопасно действовать.\n\n"
        "⚠️ Важно: никогда не отправляйте сюда пароли, коды из СМС, номера банковских карт и паспортные данные.\n\n"
        "Команды бота:\n"
        "/schemes — 8 основных схем мошенников\n"
        "/quiz — мини-тренажёр «Распознай мошенника»\n"
        "/help — экстренные телефоны и план спасения\n"
        "/clear — очистить память и разобрать новую ситуацию"
    )
    await message.answer(welcome_text, reply_markup=get_action_keyboard())


@dp.message(Command("clear"))
async def cmd_clear(message: Message) -> None:
    logger.info("Команда /clear от пользователя %s", message.from_user.id)
    user_histories[message.from_user.id].clear()
    await message.answer("🔄 Память диалога очищена. Опишите новую ситуацию для проверки.")


@dp.message(Command("schemes"))
async def cmd_schemes(message: Message) -> None:
    logger.info("Команда /schemes от пользователя %s", message.from_user.id)
    schemes_text = (
        "📋 8 основных схем интернет-мошенничества:\n\n"
        "1. Звонки от «банка», «МВД» или «ЦБ» — пугают потерей денег или статьей УК, требуют перевести средства на «безопасный счет».\n"
        "2. Взлом «Госуслуг» — звонят от имени «оператора связи», «Почты» или «поликлиники» и просят продиктовать код из СМС.\n"
        "3. Фишинговые ссылки — поддельные сайты голосований, выплат или доставки, где просят ввести пароль или данные карты.\n"
        "4. Взлом аккаунта знакомого — просьбы срочно занять денег на чужую карту или поддельные голосовые сообщения.\n"
        "5. Вредоносные файлы .apk — присылают в чат файл под видом фото или списка должников («Это ты на фото?»).\n"
        "6. Обман на досках объявлений — уводят из встроенного чата в мессенджер и присылают ссылку на «безопасную сделку».\n"
        "7. Псевдоинвестиции и обратный выкуп — обещают легкий заработок, но требуют оплатить «налог» для вывода денег.\n"
        "8. Удаленный доступ — просят установить AnyDesk/RustDesk или включить демонстрацию экрана."
    )
    await message.answer(schemes_text, reply_markup=get_action_keyboard())


@dp.message(Command("help"))
async def cmd_help(message: Message) -> None:
    logger.info("Команда /help от пользователя %s", message.from_user.id)
    help_text = (
        "🚨 Экстренный план, если вы уже передали данные, установили файл или перевели деньги:\n\n"
        "1. Положите трубку и прекратите любое общение с мошенником.\n"
        "2. Если установили файл .apk — немедленно включите «Авиарежим» на телефоне и удалите неизвестное приложение в настройках.\n"
        "3. Заблокируйте карту в приложении банка или позвоните по официальному номеру с обратной стороны карты.\n"
        "4. Смените пароли от мессенджера, почты и «Госуслуг», нажмите «Завершить все другие сеансы».\n"
        "5. Если взломали «Госуслуги» — позвоните на горячую линию 8 (800) 100-70-10 или обратитесь в МФЦ с паспортом.\n"
        "6. Сделайте скриншоты переписки и чеков, затем подайте заявление в полицию по номеру 102 или 112."
    )
    await message.answer(help_text)


@dp.message(Command("quiz"))
async def cmd_quiz(message: Message) -> None:
    idx = random.randrange(len(QUIZ_SCENARIOS))
    scenario = QUIZ_SCENARIOS[idx]
    quiz_kb = InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(text="🚨 Это мошенники", callback_data=f"quiz_{idx}_1"),
                InlineKeyboardButton(text="✅ Это безопасно", callback_data=f"quiz_{idx}_0"),
            ]
        ]
    )
    await message.answer(
        f"🎯 Тренировочная ситуация:\n\n«{scenario['text']}»\n\nКак вы считаете, это обман?",
        reply_markup=quiz_kb,
    )


@dp.callback_query(F.data == "emergency_help")
async def cb_emergency(callback: CallbackQuery) -> None:
    await callback.answer()
    if callback.message:
        await cmd_help(callback.message)


@dp.callback_query(F.data == "show_contacts")
async def cb_contacts(callback: CallbackQuery) -> None:
    await callback.answer()
    contacts_text = (
        "📞 Официальные каналы помощи (РФ):\n\n"
        "— Ваш банк: короткий номер на обороте банковской карты (900, 1000 и др.).\n"
        "— Полиция и экстренные службы: 112 или 102.\n"
        "— Поддержка портала «Госуслуги»: 8 (800) 100-70-10.\n"
        "— Проверка финансовых компаний (Банк России): cbr.ru"
    )
    if callback.message:
        await callback.message.answer(contacts_text)


@dp.callback_query(F.data == "start_quiz")
async def cb_quiz_start(callback: CallbackQuery) -> None:
    await callback.answer()
    if callback.message:
        await cmd_quiz(callback.message)


@dp.callback_query(F.data == "clear_chat")
async def cb_clear(callback: CallbackQuery) -> None:
    user_histories[callback.from_user.id].clear()
    await callback.answer("Память очищена")
    if callback.message:
        await callback.message.answer("🔄 Память диалога очищена. Опишите новую ситуацию для проверки.")


@dp.callback_query(F.data.startswith("quiz_"))
async def cb_quiz_answer(callback: CallbackQuery) -> None:
    _, idx_str, user_choice_str = callback.data.split("_")
    idx = int(idx_str)
    user_thinks_scam = user_choice_str == "1"
    scenario = QUIZ_SCENARIOS[idx]

    is_correct = user_thinks_scam == scenario["is_scam"]
    header = "🎉 Верно!" if is_correct else "❌ Ошибка!"
    next_kb = InlineKeyboardMarkup(
        inline_keyboard=[
            [InlineKeyboardButton(text="➡️ Следующий вопрос тренажёра", callback_data="start_quiz")]
        ]
    )
    await callback.answer()
    if callback.message:
        await callback.message.answer(f"{header}\n\n{scenario['explanation']}", reply_markup=next_kb)


@dp.message(F.text)
async def handle_situation(message: Message) -> None:
    user_id = message.from_user.id
    raw_text = (message.text or "").strip()
    if not raw_text:
        return

    logger.info("Входящий запрос от %s (%d симв.): %s", user_id, len(raw_text), raw_text[:60])
    await message.bot.send_chat_action(chat_id=message.chat.id, action=ChatAction.TYPING)

    try:
        result = await run_ai_analysis(
            raw_text=raw_text,
            history=user_histories[user_id],
        )
        logger.info("Ответ ИИ для %s готов за %.2f сек.", user_id, result["elapsed_sec"])

        reply_text = result["reply"]
        if result["had_sensitive"]:
            reply_text = (
                "🔐 ВНИМАНИЕ: я автоматически скрыл ваши личные реквизиты перед проверкой. "
                "Удалите своё предыдущее сообщение из чата!\n\n" + reply_text
            )

        chunks = split_text(reply_text)
        for i, chunk in enumerate(chunks):
            kb = get_action_keyboard() if i == len(chunks) - 1 else None
            await message.answer(chunk, reply_markup=kb)

    except ValueError as e:
        logger.error("Ошибка конфигурации API: %s", e)
        await message.answer("⚠️ В переменных окружения не указан API_KEY нейросети.")
    except APITimeoutError:
        logger.error("Тайм-аут API (%.0f сек.) при запросе от %s", AI_TIMEOUT, user_id)
        await message.answer(
            "⏳ Сервер нейросети не ответил вовремя. Попробуйте отправить запрос ещё раз через 10 секунд."
        )
    except AuthenticationError:
        logger.error("Ошибка авторизации API (неверный API_KEY) для %s", BASE_URL)
        await message.answer(
            "⚠️ Сервер нейросети отклонил API_KEY. Проверьте ключ в переменных окружения."
        )
    except NotFoundError:
        logger.error("Модель %s не найдена на сервере %s", MODEL_NAME, BASE_URL)
        await message.answer(
            f"⚠️ Модель «{MODEL_NAME}» не найдена на сервере API. Проверьте переменную MODEL_NAME."
        )
    except APIConnectionError as e:
        logger.error("Ошибка сетевого соединения с API %s: %s", BASE_URL, e)
        await message.answer(
            "⚠️ Не удалось подключиться к серверу нейросети. Проверьте переменную BASE_URL или попробуйте позже."
        )
    except APIStatusError as e:
        logger.error("Сервер API вернул статус %s: %s", e.status_code, e.message)
        await message.answer(
            f"⚠️ Сервер нейросети временно вернул ошибку ({e.status_code}). Попробуйте повторить запрос чуть позже."
        )
    except Exception as e:
        logger.exception("Непредвиденная ошибка при обработке сообщения: %s", e)
        await message.answer(
            "⚠️ Произошла ошибка при проверке ситуации. Повторите запрос через несколько секунд."
        )


async def main() -> None:
    if is_placeholder(BOT_TOKEN):
        logger.error("❌ Не задан BOT_TOKEN! Укажите его в переменных окружения BotHost или в config.py.")
        sys.exit(1)

    if is_placeholder(API_KEY):
        logger.warning("⚠️ API_KEY ещё не заполнен — нейросеть не сможет отвечать.")

    logger.info("⚙️ Модель нейросети: %s | Сервер: %s | Тайм-аут: %.0f сек.", MODEL_NAME, BASE_URL, AI_TIMEOUT)
    if PROXY_URL:
        logger.info("🌐 Прокси Telegram: %s", PROXY_URL)
    else:
        logger.info("🌐 Подключение к Telegram: напрямую (без прокси)")

    try:
        while True:
            session = AiohttpSession(proxy=PROXY_URL) if PROXY_URL else AiohttpSession()
            bot = Bot(token=BOT_TOKEN, session=session)
            try:
                me = await bot.get_me()
                logger.info("✅ Бот @%s успешно запущен и ждёт сообщения в Telegram!", me.username)
                await bot.delete_webhook(drop_pending_updates=True)
                await dp.start_polling(bot)
                break
            except TelegramUnauthorizedError:
                logger.error("❌ Неверный BOT_TOKEN! Проверьте токен в настройках BotHost.")
                break
            except asyncio.CancelledError:
                logger.info("Остановка бота...")
                break
            except Exception as e:
                logger.exception("⚠️ Ошибка связи с Telegram (%s). Повторная попытка через 5 секунд...", e)
                await asyncio.sleep(5)
            finally:
                await bot.session.close()
    finally:
        await llm_client.close()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        logger.info("Бот остановлен пользователем.")
