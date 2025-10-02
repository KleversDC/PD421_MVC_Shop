using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using PD421_MVC_Shop.Models;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;

// Обмежуємо доступ тільки для користувачів з роллю 'admin'
[Authorize(Roles = "admin")]
public class UsersModel : PageModel
{
    private readonly UserManager<ApplicationUser> _userManager;
    private readonly RoleManager<IdentityRole> _roleManager;

    public UsersModel(UserManager<ApplicationUser> userManager, RoleManager<IdentityRole> roleManager)
    {
        _userManager = userManager;
        _roleManager = roleManager;
    }

    // ViewModel для відображення користувачів у таблиці
    public class UserViewModel
    {
        public string Id { get; set; }
        public string FullName { get; set; }
        public string Email { get; set; }
        public string CurrentRole { get; set; }
    }

    [BindProperty]
    public string UserId { get; set; }

    [BindProperty]
    public string NewRole { get; set; }

    public List<UserViewModel> Users { get; set; }

    public async Task OnGetAsync()
    {
        var users = await _userManager.Users.ToListAsync();
        Users = new List<UserViewModel>();

        foreach (var user in users)
        {
            var roles = await _userManager.GetRolesAsync(user);
            Users.Add(new UserViewModel
            {
                Id = user.Id,
                FullName = $"{user.FirstName} {user.LastName}",
                Email = user.Email,
                CurrentRole = roles.FirstOrDefault() ?? "None"
            });
        }
    }

    // Обробник POST-запиту для зміни ролі
    public async Task<IActionResult> OnPostChangeRoleAsync()
    {
        if (string.IsNullOrEmpty(UserId) || string.IsNullOrEmpty(NewRole))
        {
            ModelState.AddModelError("", "Invalid user ID or role.");
            await OnGetAsync();
            return Page();
        }

        var user = await _userManager.FindByIdAsync(UserId);
        if (user == null)
        {
            ModelState.AddModelError("", "User not found.");
            await OnGetAsync();
            return Page();
        }

        var roles = await _userManager.GetRolesAsync(user);
        var currentRole = roles.FirstOrDefault();

        // Перевіряємо, чи роль дійсно змінилася
        if (currentRole != NewRole)
        {
            // Видаляємо поточну роль
            if (!string.IsNullOrEmpty(currentRole))
            {
                await _userManager.RemoveFromRoleAsync(user, currentRole);
            }

            // Додаємо нову роль
            if (await _roleManager.RoleExistsAsync(NewRole))
            {
                await _userManager.AddToRoleAsync(user, NewRole);
            }
            else
            {
                ModelState.AddModelError("", $"Role '{NewRole}' does not exist.");
            }
        }

        return RedirectToPage();
    }
}