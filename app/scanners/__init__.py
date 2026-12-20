from .accounts import AccountDiscovery
from .breach import BreachCheck
from .email_lookup import EmailLookup
from .email_safety import EmailSafety
from .exposure import DomainExposure, InternetExposure
from .intelx import LeakSearch
from .name_online import NameOnline
from .phone import PhoneCheck
from .stealer import DarkwebScan
from .usernames import UsernameSearch
from .wifi import WifiLocation

SCANNERS = [BreachCheck, DarkwebScan, EmailLookup, LeakSearch, AccountDiscovery, PhoneCheck, UsernameSearch, EmailSafety,
            NameOnline, InternetExposure, DomainExposure, WifiLocation]
SCANNER_BY_ID = {s.id: s for s in SCANNERS}
